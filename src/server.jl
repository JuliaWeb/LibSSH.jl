import Printf: @printf


"""
$(TYPEDEF)
$(TYPEDFIELDS)

This object wraps a `lib.ssh_event`, but it's designed to only allow adding a
single session to it. Use this in a server to poll the session. It is threadsafe.
"""
mutable struct SessionEvent
    ptr::Union{lib.ssh_event, Nothing}
    session::Session
    lock::ReentrantLock

    @doc """
    $(TYPEDSIGNATURES)

    Create an empty `SessionEvent`.
    """
    function SessionEvent(session::Session)
        ptr = lib.ssh_event_new()
        if ptr == C_NULL
            throw(LibSSHException("Could not allocate ssh_event"))
        end

        ret = lib.ssh_event_add_session(ptr, session)
        if ret != SSH_OK
            lib.ssh_event_free(ptr)
            throw(LibSSHException("Could not add Session to SessionEvent: $(ret)"))
        end

        self = new(ptr, session, ReentrantLock())
        finalizer(_finalizer, self)
    end
end

_finalizer(event::SessionEvent) = close(event; unsafe=true)

function Base.unsafe_convert(::Type{lib.ssh_event}, event::SessionEvent)
    if !isassigned(event)
        throw(ArgumentError("SessionEvent is unassigned, cannot get a pointer from it"))
    end

    return event.ptr
end

Base.lock(event::SessionEvent) = lock(event.lock)
Base.unlock(event::SessionEvent) = unlock(event.lock)

function Base.show(io::IO, event::SessionEvent)
    print(io, SessionEvent, "(ptr=$(event.ptr), session=$(event.session))")
end

"""
$(TYPEDSIGNATURES)

Non-blocking wrapper around [`lib.ssh_event_dopoll()`](@ref). This may trigger
callbacks on the session and its channels.

Returns either `SSH_OK` or `SSH_ERROR`.
"""
function event_dopoll(event::SessionEvent)
    ret = _session_trywait(event.session) do
        # Always check if the event is still assigned within the loop since it
        # may be closed at any time.
        ret = @lock event if isassigned(event)
            lib.ssh_event_dopoll(event, 0)
        else
            SSH_ERROR
        end

        # Execute any deferred closes requested by callbacks during
        # ssh_event_dopoll(). We must not close channels while libssh is
        # iterating the callback list.
        _do_deferred_channel_closes(event.session)

        return ret
    end

    return ret
end

"""
$(TYPEDSIGNATURES)

Removes the [`Session`](@ref) from the underlying `ssh_event` and frees the
event memory. This function may be safely called multiple times, and the event
will be unusable afterwards.
"""
function Base.close(event::SessionEvent; unsafe=false)
    # Developer note: this function is called by the finalizer so we can't do
    # any task switches if `unsafe=true`, including print statements.

    _close =  () -> if isassigned(event)
        # Attempt to remove the session. Note that we don't bother checking the
        # return code because some other callback may have already removed the
        # session, which will cause this to return SSH_ERROR.
        if isassigned(event.session)
            lib.ssh_event_remove_session(event, event.session)
        end

        # Free the ssh_event
        lib.ssh_event_free(event)
        event.ptr = nothing
    end

    if unsafe
        _close()
    else
        @lock event _close()
    end
end

"""
$(TYPEDSIGNATURES)

Check if a `SessionEvent` holds a valid pointer to a `lib.ssh_event`.
"""
Base.isassigned(event::SessionEvent) = !isnothing(event.ptr)

"""
$(TYPEDEF)

Wrapper around [`lib.ssh_bind`](@ref).
"""
mutable struct Bind
    ptr::Union{lib.ssh_bind, Nothing}
    addr::String
    port::UInt
    hostkey::Union{String, Nothing}
    key::Union{PKI.SshKey, Nothing}
    auth_methods::Vector{AuthMethod}
    log_verbosity::Int

    # Internal things
    _lock::ReentrantLock
    @atomic _pending_close::Bool

    # Settings for message callbacks
    _message_callback::Union{Function, Nothing}
    _message_callback_userdata::Any

    @doc """
    $(TYPEDSIGNATURES)

    Inner constructor.
    """
    function Bind(port, addr="0.0.0.0";
                  hostkey=nothing,
                  key=nothing,
                  log_verbosity=SSH_LOG_NOLOG,
                  auth_methods=[AuthMethod_Password],
                  message_callback::Union{Function, Nothing}=nothing,
                  message_callback_userdata=nothing)
        if isnothing(hostkey) && isnothing(key)
            throw(ArgumentError("Bind requires either `hostkey` or `key` to be set"))
        elseif !isnothing(hostkey) && !isnothing(key)
            throw(ArgumentError("Cannot pass both `hostkey` and `key` to Bind"))
        end

        bind_ptr = lib.ssh_bind_new()
        lib.ssh_bind_set_blocking(bind_ptr, 0)

        bind = new(bind_ptr, addr, port, hostkey, key, auth_methods, log_verbosity,
                   ReentrantLock(), false,
                   nothing, nothing)
        bind.addr = addr
        bind.port = port
        if !isnothing(hostkey)
            bind.hostkey = hostkey
        end
        if !isnothing(key)
            bind.key = key
        end
        bind.auth_methods = auth_methods
        bind.log_verbosity = log_verbosity

        if !isnothing(message_callback)
            set_message_callback(message_callback, bind, message_callback_userdata)
        end

        ret = lib.ssh_bind_listen(bind)
        if ret != SSH_OK
            msg = get_error(bind)
            lib.ssh_bind_free(bind)
            bind.ptr = nothing
            # ssh_bind_free() also frees an imported key, so null it out to stop
            # the SshKey finalizer double-freeing it (see the finalizer below).
            if !isnothing(bind.key)
                bind.key.ptr = nothing
            end
            throw(LibSSHException("Error on LibSSH.lib.ssh_bind_listen(): $(msg)"))
        end

        finalizer(bind) do bind
            close(bind)

            # When a SshKey (lib.ssh_key) is added to a lib.ssh_bind,
            # lib.ssh_bind_free() will automatically free the key. This means
            # that when the SshKey finalizer is executed it will attempt to do a
            # double-free, causing a segfault. We get around that by manually
            # setting SshKey.ptr to nothing to tell its finalizer the memory has
            # already been free'd.
            if !isnothing(bind.key)
                bind.key.ptr = nothing
            end
        end
    end
end

Base.isassigned(bind::Bind) = !isnothing(bind.ptr)

function Base.unsafe_convert(::Type{lib.ssh_bind}, bind::Bind)
    if !isassigned(bind)
        throw(ArgumentError("Bind is unassigned, cannot get a pointer from it"))
    end

    return bind.ptr
end

Base.unsafe_convert(::Type{Ptr{Cvoid}}, bind::Bind) = Ptr{Cvoid}(Base.unsafe_convert(lib.ssh_bind, bind))

function Base.show(io::IO, bind::Bind)
    print(io, Bind, "(addr=$(bind.addr), port=$(bind.port))")
end

"""
$(TYPEDSIGNATURES)

Close and free the bind.
"""
function Base.close(bind::Bind)
    if !isnothing(bind.ptr)
        lib.ssh_bind_free(bind)
        bind.ptr = nothing
    end
end

defer_close(bind::Bind) = @atomic bind._pending_close = true

"""
$(TYPEDSIGNATURES)

Lock a bind for thread-safe operations.
"""
Base.lock(bind::Bind) = lock(bind._lock)

"""
$(TYPEDSIGNATURES)

Unlock a bind.
"""
Base.unlock(bind::Bind) = unlock(bind._lock)

"""
$(TYPEDSIGNATURES)

Check if the bind has been free'd yet.
"""
Base.isopen(bind::Bind) = !isnothing(bind.ptr) && !(@atomic bind._pending_close)

"""
$(TYPEDSIGNATURES)

Get the last error set by libssh. Wrapper around [`lib.ssh_get_error()`](@ref).
"""
function get_error(bind::Bind)
    if isnothing(bind.ptr)
        throw(ArgumentError("Bind data has been free'd, cannot get its error"))
    end

    ret = lib.ssh_get_error(bind)
    return unsafe_string(ret)
end

# Supported bind options
BIND_PROPERTY_OPTIONS = Dict(:addr => (SSH_BIND_OPTIONS_BINDADDR, Cstring),
                             :port => (SSH_BIND_OPTIONS_BINDPORT, Cuint),
                             :hostkey => (SSH_BIND_OPTIONS_HOSTKEY, Cstring),
                             :key => (SSH_BIND_OPTIONS_IMPORT_KEY, lib.ssh_key),
                             :log_verbosity => (SSH_BIND_OPTIONS_LOG_VERBOSITY, Cint))

# Helper function to get the types in a Union
union_types(x::Union) = (x.a, union_types(x.b)...)
union_types(x::Type) = (x,)

function Base.setproperty!(bind::Bind, name::Symbol, value)
    @lock bind begin
        if name ∉ fieldnames(Bind)
            error("type Bind has no field $(name)")
        end

        ret = -1

        if name ∉ keys(BIND_PROPERTY_OPTIONS)
            return setfield!(bind, name, value)
        else
            # We don't allow 'unsetting' options, that would be too complicated to implement
            if isnothing(value)
                throw(ArgumentError("Setting Bind options to nothing is unsupported"))
            end

            # There's some weirdness around saving strings, so we do some special-casing
            # here to handle them.
            option, ctype = BIND_PROPERTY_OPTIONS[name]
            is_string = ctype == Cstring
            GC.@preserve value begin
                cvalue = if is_string
                    Ptr{Cvoid}(Base.unsafe_convert(ctype, value))
                elseif value isa PKI.SshKey
                    value.ptr
                else
                    Ref(Base.cconvert(ctype, value))
                end

                ret = lib.ssh_bind_options_set(bind, option, cvalue)
            end
        end

        if ret != 0
            throw(LibSSHException("Error setting Bind.$(name) to $(value): $(ret)"))
        end

        # Get the type of the field in the struct. Some of them are unions, in which
        # case we select the first non-Nothing type in the Union. If the saved type
        # doesn't match the type of the passed value, we convert it.
        final_value = value
        saved_type = fieldtype(Bind, name)
        if saved_type isa Union
            possible_types = filter(!=(Nothing), union_types(saved_type))
            saved_type = possible_types[1]
        end
        if !(value isa saved_type)
            final_value = saved_type(value)
        end

        return setfield!(bind, name, final_value)
    end
end

# Wrapper around the user-defined message callback
function _message_callback_wrapper(session_ptr::lib.ssh_session, message::lib.ssh_message, bind_ptr::Ptr{Cvoid})::Cint
    bind::Bind = unsafe_pointer_to_objref(bind_ptr)
    session = Session(session_ptr; own=false)

    jl_result::Bool = true
    try
        jl_result = bind._message_callback(session, message, bind._message_callback_userdata)
    catch ex
        @error "Exception in message_callback!" exception=(ex, catch_backtrace())
    end

    return Cint(jl_result)
end

"""
$(TYPEDSIGNATURES)

High-level function to listen for incoming requests and pass them off to a
handler function. This will already set the auth methods on the session (from
`Bind.auth_methods`) before calling the handler.

The `poll_timeout` argument refers to the timeout for polling the bind
socket for new connections. It must be >0 because otherwise it would never wake
up if the socket was closed while waiting, but other than that the exact value
doesn't matter much. It'll only control how frequently the listen loop wakes up
to check if the bind has been closed yet.
"""
function listen(handler::Function, bind::Bind; poll_timeout=0.1)
    if poll_timeout <= 0
        throw(ArgumentError("poll_timeout=$(poll_timeout), it must be greater than 0"))
    end

    message_callback_cfunc = @cfunction(_message_callback_wrapper,
                                        Cint,
                                        (lib.ssh_session, lib.ssh_message, Ptr{Cvoid}))

    fd = _socketfd(lib.ssh_bind_get_fd(bind))
    while isopen(bind)
        poll_result = _safe_poll_fd(fd, poll_timeout; readable=true)
        if isnothing(poll_result)
            # This means the session's file descriptor has been closed (see the
            # comments for _safe_poll_fd()).
            continue
        end

        # The first thing we do is check if the Bind has been closed, because
        # that means that the file descriptor was closed while we were polling
        # it, potentially by another thread. That matters because according to
        # the close(2) docs it's unsafe to close file descriptors while they're
        # being polled in another thread because they may be reused, which could
        # lead to race conditions. Hence, we first check that the Bind hasn't
        # been closed to make sure that we didn't get a wakeup from some new
        # resource using the old file descriptor.
        if !isopen(bind)
            break
        elseif poll_result.timedout
            continue
        end

        # Accept the new connection
        session_ptr = lib.ssh_new()
        ret = lib.ssh_bind_accept(bind, session_ptr)
        if ret != SSH_OK
            throw(LibSSHException("Error when accepting new connection: $(ret)"))
        end

        session = Session(session_ptr)

        # Set the auth methods supported by the bind
        set_auth_methods(session, bind.auth_methods)

        # Set the message callback, if there is one
        if !isnothing(bind._message_callback)
            lib.ssh_set_message_callback(session_ptr, message_callback_cfunc, pointer_from_objref(bind))
        end

        # Pass off to the handler
        t = Threads.@spawn :interactive try
            handler(session)
        catch ex
            @error "Error handling SSH session!" exception=(ex, catch_backtrace())
        finally
            disconnect(session)
            close(session)
        end
        errormonitor(t)
    end
end

"""
$(TYPEDSIGNATURES)

Set authentication methods on a [`Session`](@ref).

Wrapper around [`lib.ssh_set_auth_methods()`](@ref).
"""
function set_auth_methods(session::Session, auth_methods::Vector{AuthMethod})
    bitflag = reduce(|, Int.(auth_methods))
    lib.ssh_set_auth_methods(session, bitflag)
end

"""
$(TYPEDSIGNATURES)

Set authentication methods for a `lib.ssh_message`.

Wrapper around [`lib.ssh_message_auth_set_methods()`](@ref).
"""
function set_auth_methods(msg::lib.ssh_message, auth_methods::Vector{AuthMethod})
    bitflag = reduce(|, Int.(auth_methods))
    lib.ssh_message_auth_set_methods(msg, bitflag)
end

"""
$(TYPEDSIGNATURES)

Non-blocking wrapper around [`lib.ssh_handle_key_exchange()`](@ref). Returns
`true` or `false` depending on whether the exchange succeeded.
"""
function handle_key_exchange(session::Session)::Bool
    ret = _session_trywait(session) do
        lib.ssh_handle_key_exchange(session)
    end

    return ret == SSH_OK
end

"""
$(TYPEDSIGNATURES)

Set callbacks for a Session. Wrapper around [`lib.ssh_set_server_callbacks()`](@ref).
"""
function set_server_callbacks(session::Session, callbacks::ServerCallbacks)
    ret = lib.ssh_set_server_callbacks(session, Ref(callbacks.cb_struct::lib.ssh_server_callbacks_struct))
    if ret != SSH_OK
        throw(LibSSHException("Error setting server callbacks: $(ret)"))
    end
    session.server_callbacks = callbacks
end

"""
$(TYPEDSIGNATURES)

Set message callbacks for the sessions accepted by a Bind. This must be set
before [`listen`](@ref) is called to take effect. [`listen`](@ref) will
automatically set the callback before passing the session to the user handler.

The callback function must have the signature:

    f(session::Session, msg::lib.ssh_message, userdata)::Bool

The return value indicates whether further handling of the message is necessary.
It should be `true` if the message wasn't handled or needs to be handled by
libssh, or `false` if the message was completely handled and doesn't need any
more action from libssh.
"""
function set_message_callback(f::Function, bind::Bind, userdata)
    if !hasmethod(f, (Session, lib.ssh_message, typeof(userdata)))
        throw(ArgumentError("Callback function f() doesn't have the right signature"))
    end

    bind._message_callback = f
    bind._message_callback_userdata = userdata

    return nothing
end


## Demo server

function on_auth_password(session, user, password, client)::AuthStatus
    _add_log_event!(client, :auth_password, (user, password))
    client.authenticated = password == client.password

    return client.authenticated ? AuthStatus_Success : AuthStatus_Denied
end

function on_auth_pubkey(session, user, pubkey, signature_state, client)::AuthStatus
    state = Int(signature_state)
    fingerprint = try
        PKI.get_fingerprint_hash(pubkey)
    catch
        "<unknown>"
    end
    _add_log_event!(client, :auth_pubkey, (user, fingerprint, state))

    # The client is asking whether this key would be accepted
    if state == lib.SSH_PUBLICKEY_STATE_NONE
        accepted = any(k -> PKI.key_cmp(k, pubkey, PKI.KeyCmp_Public), client.authorized_keys)
        return accepted ? AuthStatus_Success : AuthStatus_Denied
    end

    # Anything other than a verified signature is denied
    if state != lib.SSH_PUBLICKEY_STATE_VALID
        return AuthStatus_Denied
    end

    if any(k -> PKI.key_cmp(k, pubkey, PKI.KeyCmp_Public), client.authorized_keys)
        client.authenticated = true
        return AuthStatus_Success
    end

    return AuthStatus_Denied
end

function on_auth_none(session, user, client)::AuthStatus
    _add_log_event!(client, :auth_none, true)

    if client.allow_auth_none
        client.authenticated = true
    end

    return client.authenticated ? AuthStatus_Success : AuthStatus_Denied
end

function on_service_request(session, service, client)::Bool
    _add_log_event!(client, :service_request, service)
    return true
end

function on_channel_open(session, client)::Union{SshChannel, Nothing}
    _add_log_event!(client, :channel_open, true)
    sshchan = SshChannel(client.session)
    set_channel_callbacks(sshchan, client.channel_callbacks)
    push!(client.unclaimed_channels, sshchan)

    return sshchan
end

function on_channel_open_direct_tcpip(session, hostname, port, originator, originator_port, client)::Union{SshChannel, Nothing}
    _add_log_event!(client, :channel_open_direct_tcpip, (hostname, port))

    sshchan = SshChannel(client.session)
    push!(client.channel_operations, DemoServerForwarder(client, sshchan, hostname, port))

    return sshchan
end

function on_channel_env_request(session, sshchan, name, value, client)::Bool
    _add_log_event!(client, :channel_env_request, (name, value))

    client.env[name] = value

    return true
end

function on_channel_exec_request(session, sshchan, command, client)::Bool
    _add_log_event!(client, :channel_exec_request, "'$command'")
    owning_sshchan = find_unclaimed_channel(client, sshchan)
    pty = pop!(client.pty_requests, sshchan.ptr, nothing)
    push!(client.channel_operations, CommandExecutor(client, command, owning_sshchan, client.env, pty))

    return true
end

function on_channel_eof(session, sshchan, client)::Nothing
    _add_log_event!(client, :channel_eof, true)

    # For SFTP clients, close the SFTP session and defer the channel close.
    # We must not close the channel directly inside a callback because that
    # would free libssh's callback list while it is being iterated.
    for op in client.channel_operations
        if op isa SftpOperation && op.sshchan.ptr == sshchan.ptr
            close(op; defer_channel_close=true)
        end
    end

    return nothing
end

function on_channel_close(session, sshchan, client)::Nothing
    _add_log_event!(client, :channel_close, true)

    all_channels = copy(client.unclaimed_channels)
    for op in client.channel_operations
        append!(all_channels, getchannels(op))
    end

    # It's ok if we don't find a matching channel, that just means that we've
    # already closed it from our side. We defer the close to avoid freeing
    # libssh's callback list while it is being iterated.
    idx = findfirst(x -> x.ptr == sshchan.ptr, all_channels)
    if !isnothing(idx)
        defer_close(all_channels[idx])
    end

    return nothing
end

function on_channel_pty_request(session, sshchan, term, width, height, pxwidth, pxheight, client)::Bool
    _add_log_event!(client, :channel_pty_request, (term, width, height, pxwidth, pxheight))

    # Commands are run in the PTY with `setsid` from util-linux
    if Sys.islinux()
        client.pty_requests[sshchan.ptr] = (term, width, height)
        return true
    else
        return false
    end
end

function on_message(session, msg::lib.ssh_message, demo_server)::Bool
    # Find the client to which the session belongs
    idx = findfirst(client -> client.session.ptr == session.ptr, demo_server.clients)
    if isnothing(idx)
        @warn "Couldn't find a client for session $(session.ptr)"
        return true
    end
    client = demo_server.clients[idx]

    msg_type = message_type(msg)
    msg_subtype = message_subtype(msg)
    _add_log_event!(client, :message_request, (msg_type, msg_subtype))

    # Handle keyboard-interactive authentication
    if msg_type == RequestType_Auth && msg_subtype == lib.SSH_AUTH_METHOD_INTERACTIVE
        if client.authenticated
            _add_log_event!(client, :auth_kbdint, "already authenticated")
            lib.ssh_message_auth_reply_success(msg, Int(false))
            return false
        end

        if !lib.ssh_message_auth_kbdint_is_response(msg)
            # This means the user is requesting authentication
            user = lib.ssh_message_auth_user(msg)
            _add_log_event!(client, :auth_kbdint, user)
            message_auth_interactive_request(msg, "Demo server login", "Enter your details.",
                                                 ["Password: ", "Token: "], [true, true])
            return false
        else
            # Now they're responding to our prompts
            n_answers = lib.ssh_userauth_kbdint_getnanswers(session)

            # If they didn't return the correct number of answers, deny the request
            if n_answers != 2
                _add_log_event!(client, :auth_kbdint, "denied")
                lib.ssh_message_reply_default(msg)
                return false
            end

            # Get the answers and check them
            password = lib.ssh_userauth_kbdint_getanswer(session, 0)
            token = lib.ssh_userauth_kbdint_getanswer(session, 1)
            if password == "foo" && token == "bar"
                _add_log_event!(client, :auth_kbdint, "accepted with '$password' and '$token'")
                lib.ssh_message_auth_reply_success(msg, Int(false))
                client.authenticated = true
                return false
            end

            return true
        end
    end

    return true
end

@kwdef mutable struct Client
    id::Int
    session::Session
    verbose::Bool
    password::Union{String, Nothing}
    allow_auth_none::Bool = false
    authorized_keys::Vector{PKI.SshKey} = PKI.SshKey[]
    authenticated::Bool = false

    session_event::Union{SessionEvent, Nothing} = nothing
    channel_callbacks::ChannelCallbacks = ChannelCallbacks()
    unclaimed_channels::Vector{SshChannel} = SshChannel[]
    channel_operations::Vector{Any} = []

    sftp_session::Union{lib.sftp_session, Nothing} = nothing

    env::Dict{String, String} = Dict{String, String}()
    pty_requests::Dict{lib.ssh_channel, Tuple{String, Int, Int}} = Dict{lib.ssh_channel, Tuple{String, Int, Int}}()

    task::Union{Task, Nothing} = nothing
    log_timeline::Vector = []
    log_lock::ReentrantLock = ReentrantLock()
    log_id::Int = 1
    callback_log::Dict{Symbol, Vector} = Dict{Symbol, Vector}()
end

function Base.show(io::IO, client::Client)
    print(io, Client, "(id=$(client.id), session=$(client.session))")
end

function Base.close(client::Client)
    # Wake up all existing waiters on the session. We have to do this before
    # closing the SessionEvent because wait(::SessionEvent) involves waiting on
    # the session. It's not great. Ideally it would be possible to close() a
    # SessionEvent without closing its session.
    closewait(client.session)

    close(client.session_event)
    wait(client.task)

    for op in client.channel_operations
        close(op)
    end

    for sshchan in client.unclaimed_channels
        close(sshchan)
    end

    close(client.session)
end

#=
This is a helper function to find an unclaimed, owning SshChannel in a
Client. It's meant to be called from within callbacks.

Note that we ignore the callbacks usual `sshchan` argument in favour of the
Client's owning SshChannel. That's extremely important! `sshchan` is a
non-owning SshChannel created by the callback over the underlying
lib.ssh_channel pointer, which means that `sshchan` and some owning
`client.sshchan` are two distinct Julia objects with pointers to the same
lib.ssh_channel struct.

If we were to pass `sshchan` instead, exec_command() would attempt to close
`sshchan`, which would free the underlying lib.ssh_channel, which would cause a
double-free later when we close `client.sshchan`. That's why close()'ing
non-owning SshChannels is forbidden.
=#
function find_unclaimed_channel(client::Client, sshchan)
    idx = findfirst(x -> x.ptr == sshchan.ptr, client.unclaimed_channels)
    if isnothing(idx)
        error("Couldn't find the requested SshChannel in the client")
    end

    return popat!(client.unclaimed_channels, idx)
end

"""
$(TYPEDEF)
$(TYPEDFIELDS)
"""
@kwdef mutable struct DemoServer
    bind::Bind
    listener_task::Union{Task, Nothing} = nothing
    sshchan::Union{SshChannel, Nothing} = nothing
    verbose::Bool = false
    password::Union{String, Nothing} = nothing
    allow_auth_none::Bool = false
    authorized_keys::Vector{PKI.SshKey} = PKI.SshKey[]

    clients::Vector{Client} = Client[]
end

function Base.show(io::IO, ds::DemoServer)
    print(io, DemoServer, "(bind.port=$(ds.bind.port))")
end

"""
$(TYPEDSIGNATURES)

Creates a [`DemoServer`](@ref).

# Arguments

- `port`: The port to listen to.
- `verbose=false`: This verbosity doesn't refer to the log messages from libssh but
  from the `DemoServer`. If this is `true` it print messages on events like
  authentication etc. Useful for high-level debugging. The events can always be
  printed afterwards with [`print_timeline`](@ref).
- `password=nothing`: The password to use if password authentication is enabled.
- `allow_auth_none`: Whether to allow authentication without any credentials
  being presented.
- `auth_methods=[AuthMethod_None, AuthMethod_Password]`: A list of
  authentication methods to enable. See [`AuthMethod`](@ref).
- `authorized_keys=PKI.SshKey[]`: A list of public keys that will be accepted
  when `AuthMethod_PublicKey` is enabled.
- `log_verbosity=nothing`: Controls the logging of libssh itself. This could be
  e.g. `lib.SSH_LOG_WARNING` (see the [upstream
  documentation](https://api.libssh.org/stable/group__libssh__log.html#ga06fc87d81c62e9abb8790b6e5713c55b)).
"""
function DemoServer(port::Int; verbose::Bool=false,
                    password::Union{String, Nothing}=nothing,
                    allow_auth_none=false,
                    auth_methods=[AuthMethod_None, AuthMethod_Password],
                    authorized_keys::Vector{PKI.SshKey}=PKI.SshKey[],
                    log_verbosity=SSH_LOG_NOLOG)
    if AuthMethod_Password in auth_methods && isnothing(password)
        throw(ArgumentError("You must pass `password` to DemoServer since password authentication is enabled"))
    end
    if AuthMethod_PublicKey in auth_methods && isempty(authorized_keys)
        throw(ArgumentError("You must pass `authorized_keys` to DemoServer since public key authentication is enabled"))
    end

    key = PKI.generate(PKI.KeyType_ed25519)
    bind = Bind(port; auth_methods, key, log_verbosity)

    demo_server = DemoServer(; bind, verbose, password, allow_auth_none, authorized_keys)

    set_message_callback(on_message, bind, demo_server)

    demo_server.listener_task = Threads.@spawn try
        listen(session -> _handle_client(session, demo_server), bind)
    catch ex
        @error "Error during listen()" exception=(ex, catch_backtrace())
    end

    return demo_server
end

"""
$(TYPEDSIGNATURES)

Do-constructor to execute a function `f()` while the server is running and have
it safely cleaned up afterwards. There are two keyword arguments to be aware of:
- `timeout` (default 10s): set a timeout in seconds for `f()`. If `f()` doesn't finish before
  the timeout an `InterruptException` will be thrown to it.
- `kill_timeout` (default 3s): set a waiting time in seconds for `f()` to exit *after*
  throwing it an `InterruptException`. Sometimes you may want to cleanup things
  before exiting, and this gives some time to do that. If `f()` isn't finished
  after `kill_timeout` no futher action will be taken.

`args` and `kwargs` will all be passed to [`DemoServer(::Int)`](@ref).

# Examples

```julia-repl
julia> import LibSSH: DemoServer

julia> DemoServer(2222; password="foo") do
           run(`sshpass -p foo ssh -o NoHostAuthenticationForLocalhost=yes -p 2222 localhost echo 'Hello world!'`)
       end
Hello world!
```
"""
function DemoServer(f::Function, args...; timeout=10, kill_timeout=3, kwargs...)
    demo_server = DemoServer(args...; kwargs...)

    timer = Timer(timeout)
    parent_testsets = get(task_local_storage(), :__BASETESTNEXT__, [])
    still_running = true
    t = Threads.@spawn try
        # Copy the testsets from the parent task so all @test uses in f() get
        # reported properly.
        task_local_storage(:__BASETESTNEXT__, parent_testsets)

        f()
    finally
        still_running = false
        close(timer)
    end
    errormonitor(t)

    # Wait for a timeout or the function to finish
    try
        wait(timer)
    catch
        # An exception means that the function finished in time and closed
        # the timer early.
    end

    # If the function is still running, we attempt to kill it explicitly
    kill_failed = nothing
    if still_running
        Threads.@spawn Base.throwto(t, InterruptException())
        result = timedwait(() -> istaskdone(t), kill_timeout)
        kill_failed = result == :timed_out
    end

    # After attempting to kill the function we stop the server
    close(demo_server)

    # If there was a timeout we throw an exception, otherwise we wait() on
    # the task, which will cause any exeption thrown by f() to bubble up.
    if !isnothing(kill_failed)
        kill_failed_msg = (kill_failed && !istaskdone(t)) ? " (failed to kill function after $(kill_timeout)s, it's still running)" : ""
        error("DemoServer function timed out after $(timeout)s" * kill_failed_msg)
    else
        wait(t)
    end

    return demo_server, fetch(t)
end

function _handle_client(session::Session, ds::DemoServer)
    client = Client(; id=length(ds.clients) + 1,
                    session,
                    password=ds.password,
                    allow_auth_none=ds.allow_auth_none,
                    authorized_keys=ds.authorized_keys,
                    verbose=ds.verbose)
    server_callbacks = ServerCallbacks(client;
                                       on_auth_password=on_auth_password,
                                       on_auth_none=on_auth_none,
                                       on_auth_pubkey=on_auth_pubkey,
                                       on_service_request=on_service_request,
                                       on_channel_open_request_session=on_channel_open,
                                       on_channel_open_request_direct_tcpip=on_channel_open_direct_tcpip)
    client.channel_callbacks = ChannelCallbacks(client;
                                                on_eof=on_channel_eof,
                                                on_close=on_channel_close,
                                                on_pty_request=on_channel_pty_request,
                                                on_exec_request=on_channel_exec_request,
                                                on_env_request=on_channel_env_request,
                                                on_subsystem_request=on_channel_subsystem_request)
    client.task = current_task()

    set_server_callbacks(session, server_callbacks)
    if !handle_key_exchange(session)
        @error "Key exchange failed"
        return
    end

    push!(ds.clients, client)

    client.session_event = SessionEvent(session)
    while isassigned(client.session_event)
        ret = try
            event_dopoll(client.session_event)
        catch ex
            if ex isa InvalidStateException || ex isa LibSSHException
                break
            else
                rethrow()
            end
        end

        if ret != SSH_OK
            break
        end
    end

    close(client.session_event)
end

"""
$(TYPEDSIGNATURES)

Stop and clean up a [`DemoServer`](@ref). This closes the listener, any
connected clients, and the underlying [`Bind`](@ref). It's safe to call multiple
times.
"""
function Base.close(demo_server::DemoServer)
    if !isnothing(demo_server.listener_task)
        defer_close(demo_server.bind)
        wait(demo_server.listener_task)
        demo_server.listener_task = nothing

        for client in demo_server.clients
            close(client)
        end

        close(demo_server.bind)
    end
end

function _add_log_event!(client::Client, callback_name::Symbol, event; printf=false)
    @lock client.log_lock begin
        if !haskey(client.callback_log, callback_name)
            client.callback_log[callback_name] = []
        end

        log_vector = client.callback_log[callback_name]
        push!(log_vector, event)
        push!(client.log_timeline, (callback_name, lastindex(log_vector), time()))

        if client.verbose
            timestamp = Dates.format(Dates.now(), Dates.ISOTimeFormat)
            msg = "$timestamp DemoServer client $(client.id): $callback_name $event"

            if printf
                @ccall printf("[ Info: $(msg)\n"::Cstring)::Cint
                Libc.flush_cstdio()
            else
                @info msg
                flush(stdout)
            end
        end
    end
end

"""
$(TYPEDSIGNATURES)

Print a nicely formatted timeline of callbacks and their logged data. Useful
when debugging.
"""
function print_timeline(ds::DemoServer)
    duration = ds.log_timeline[end][3] - ds.log_timeline[1][3]
    @printf("%d callbacks in %.3fs\n", length(ds.log_timeline), duration)

    for (id, (callback_name, log_idx, _)) in enumerate(ds.log_timeline)
        @printf("%-4d %-30s %s\n",
                id,
                callback_name,
                string(ds.callback_log[callback_name][log_idx]))
    end
end

## Execute commands

function on_exec_channel_eof(session, sshchan, executor)
    _add_log_event!(executor.client, :exec_channel_eof, true)
end

function on_exec_channel_close(session, sshchan, executor)
    _add_log_event!(executor.client, :exec_channel_close, true)

    # Closing the master hangs up the command
    if executor.stdin isa Base.TTY
        close(executor.stdin)
    end
end

struct Winsize
    row::UInt16
    col::UInt16
    xpixel::UInt16
    ypixel::UInt16
end

function on_exec_channel_pty_window_change(session, sshchan, width, height, pxwidth, pxheight, executor)::Bool
    _add_log_event!(executor.client, :exec_channel_pty_window_change, (width, height))
    wait(executor._started_event)

    # TIOCSWINSZ
    ret = @ccall ioctl(executor.pty_master::Cint, 0x5414::Culong; Ref(Winsize(height, width, 0, 0))::Ref{Winsize})::Cint
    return ret == 0
end

function on_exec_channel_data(session, sshchan, data, is_stderr, executor)
    _add_log_event!(executor.client, :exec_channel_data, length(data))

    # Wait for the command to have been started and the pipe to have been opened
    timedwait(10) do
        try
            isopen(executor.stdin)
        catch
            false
        end
    end

    write(executor.stdin, data)
    return length(data)
end

function exec_command(executor)
    sshchan = executor.sshchan
    cmd_str = join(Base.shell_split(executor.command), " ")

    if isnothing(executor.pty)
        cmd_stdout = ChannelBuffer(sshchan, false)
        cmd_stderr = ChannelBuffer(sshchan, true)

        # Start the process and wait for it
        cmd = setenv(ignorestatus(`sh -c $(cmd_str)`), executor.env)
        proc = run(pipeline(cmd; stdin=executor.stdin, stdout=cmd_stdout, stderr=cmd_stderr); wait=false)
        executor.process = proc
        notify(executor._started_event)
        wait(proc)

        close(executor.stdin)
        close(cmd_stdout)
        close(cmd_stderr)
    else
        term, cols, rows = executor.pty
        master, slave = Ref{Cint}(), Ref{Cint}()
        ret = @ccall openpty(master::Ptr{Cint}, slave::Ptr{Cint}, C_NULL::Ptr{Cvoid}, C_NULL::Ptr{Cvoid},
                             Ref(Winsize(rows, cols, 0, 0))::Ref{Winsize})::Cint
        Base.systemerror(:openpty, ret != 0)
        # FD_CLOEXEC, otherwise the command inherits the master and closing
        # ours doesn't hang it up.
        @ccall fcntl(master[]::Cint, 2::Cint; 1::Cint)::Cint
        executor.pty_master = master[]
        executor.stdin = Base.TTY(RawFD(master[]))

        # `setsid -c` makes the PTY the command's controlling terminal, so it
        # gets a SIGHUP when the master is closed.
        cmd = setenv(ignorestatus(`setsid -c sh -c $(cmd_str)`), merge(executor.env, Dict("TERM" => term)))
        slave_fd = RawFD(slave[])
        proc = run(pipeline(cmd; stdin=slave_fd, stdout=slave_fd, stderr=slave_fd); wait=false)
        @ccall close(slave[]::Cint)::Cint
        executor.process = proc
        notify(executor._started_event)

        # Reading the master fails with EIO once the command has exited
        try
            while true
                data = readavailable(executor.stdin)
                if isempty(data) || !isopen(sshchan)
                    break
                end
                write(sshchan, data)
            end
        catch ex
            if !(ex isa Base.IOError)
                rethrow()
            end
        end

        wait(proc)
        close(executor.stdin)
    end

    # Clean up
    if isopen(sshchan)
        # Note that we send EOF before the exit status (like OpenSSH can do) so
        # that clients are tested against that ordering.
        closewrite(sshchan)
        channel_request_send_exit_status(sshchan, proc.exitcode)
    end

    close(sshchan)
end

# This is a helper IO type that exists for the sole purpose of asynchronously
# forwarding output from commands back to the SshChannel. Other containers like
# IOBuffer aren't thread-safe and can't be used so this implements a minimal,
# thread-safe IO type based on Channels.
mutable struct ChannelBuffer <: IO
    channel::Channel{Vector{UInt8}}
    sshchan::SshChannel
    is_stderr::Bool
    task::Task

    function ChannelBuffer(sshchan, is_stderr)
        self = new(Channel{Vector{UInt8}}(), sshchan, is_stderr)
        self.task = Threads.@spawn for data in self.channel
            # Write the output to the channel. We first check if the channel is open in
            # case it's been killed suddenly in the meantime.
            if isopen(sshchan)
                write(self.sshchan, data; stderr=self.is_stderr)
            end
        end
        errormonitor(self.task)

        return self
    end
end

function Base.write(chbuf::ChannelBuffer, data::Vector{UInt8})
    put!(chbuf.channel, data)
    return length(data)
end

function Base.close(chbuf::ChannelBuffer)
    close(chbuf.channel)
    wait(chbuf.task)
end

@kwdef mutable struct CommandExecutor
    client::Client
    command::String
    sshchan::SshChannel
    env::Dict{String, String}
    pty::Union{Tuple{String, Int, Int}, Nothing} = nothing
    task::Union{Task, Nothing} = nothing
    process::Union{Base.Process, Nothing} = nothing
    stdin::Union{Base.PipeEndpoint, Base.TTY} = Base.PipeEndpoint()
    pty_master::Cint = -1

    _started_event::Base.Event = Base.Event()
end

function CommandExecutor(client::Client, command::String, sshchan::SshChannel, env, pty)
    if !sshchan.owning
        throw(ArgumentError("The passed SshChannel is non-owning, CommandExecutor requires an owning SshChannel"))
    end

    executor = CommandExecutor(; client, command, sshchan, env, pty)
    callbacks = ChannelCallbacks(executor;
                                 on_data=on_exec_channel_data,
                                 on_eof=on_exec_channel_eof,
                                 on_close=on_exec_channel_close,
                                 on_pty_window_change=on_exec_channel_pty_window_change)
    set_channel_callbacks(sshchan, callbacks)

    executor.task = Threads.@spawn try
        exec_command(executor)
    catch ex
        @error "Error when running command" exception=(ex, catch_backtrace())
    end
    errormonitor(executor.task)

    return executor
end

function Base.close(executor::CommandExecutor)
    wait(executor._started_event)
    kill(executor.process)
    close(executor.stdin)
    wait(executor.task)
end

getchannels(executor::CommandExecutor) = [executor.sshchan]

# Direct port forwarding

function on_fwd_channel_eof(session, sshchan, forwarder)::Nothing
    _add_log_event!(forwarder.client, :fwd_channel_eof, true)
end

function on_fwd_channel_data(session, sshchan, data, is_stderr, forwarder)::Int
    _add_log_event!(forwarder.client, :fwd_channel_data, length(data))

    # When we receive data from the channel, write it to the forwarding socket
    write(forwarder.socket, data)

    return length(data)
end

function on_fwd_channel_close(session, sshchan, forwarder)::Nothing
    _add_log_event!(forwarder.client, :fwd_channel_close, true)
end

function on_fwd_channel_exit_status(session, sshchan, exitcode, forwarder)::Nothing
    _add_log_event!(forwarder.client, :fwd_channel_exit_status, exitcode)
end

@kwdef mutable struct DemoServerForwarder
    client::Client
    sshchan::SshChannel
    socket::Sockets.TCPSocket = Sockets.TCPSocket()
    task::Union{Task, Nothing} = nothing
end

function DemoServerForwarder(client::Client, sshchan::SshChannel, hostname::String, port::Integer)
    self = DemoServerForwarder(; client, sshchan)
    channel_callbacks = ChannelCallbacks(self;
                                         on_eof=on_fwd_channel_eof,
                                         on_close=on_fwd_channel_close,
                                         on_data=on_fwd_channel_data,
                                         on_exit_status=on_fwd_channel_exit_status)
    set_channel_callbacks(sshchan, channel_callbacks)

    # Set up the listener socket. Restrict ourselves to IPv4 for simplicity
    # since the test HTTP servers bind to the IPv4 loopback interface (and
    # you're not using this in production, right?).
    self.socket = Sockets.connect(getaddrinfo(hostname, IPv4), port)
    self.task = Threads.@spawn try
        _forward_socket_data(self)
    catch ex
        @error "Error in port fowarding socket handler!" exception=(ex, catch_backtrace())
    end
    errormonitor(self.task)

    return self
end

getchannels(forwarder::DemoServerForwarder) = [forwarder.sshchan]

function Base.close(forwarder::DemoServerForwarder)
    close(forwarder.socket)
    wait(forwarder.task)
end

function _forward_socket_data(forwarder::DemoServerForwarder)
    sock = forwarder.socket

    # Loop while the connection is open
    while isopen(sock)
        # Read some data
        data = readavailable(sock)

        if !isempty(data) && isopen(forwarder.sshchan)
            # If we got something, write it to the channel
            _add_log_event!(forwarder.client, :fwd_socket_data, length(data))
            write(forwarder.sshchan, data)
        elseif isempty(data) && eof(sock)
            # Otherwise it means the remote closed the connection and we
            # can shutdown the port forward if it's still open.
            close(sock)
            if isopen(forwarder.sshchan)
                if iswritable(forwarder.sshchan)
                    closewrite(forwarder.sshchan; allow_fail=true)
                end
                close(forwarder.sshchan; allow_fail=true)
            end
        elseif eof(forwarder.sshchan)
            # Or if the client closed the connection we also shutdown
            # the port.
            close(sock)
        end
    end
end

## SFTP

function on_channel_subsystem_request(session, sshchan, subsystem, client)::Bool
    _add_log_event!(client, :channel_subsystem_request, subsystem)

    if subsystem == "sftp"
        # libssh's SFTP server implementation is guarded by a `#ifndef _WIN32`
        # in src/sftpserver.c, and the Windows stub of
        # sftp_channel_default_data_callback() returns SSH_ERROR for every
        # packet. That means we would never reply to the client's SSH_FXP_INIT
        # and it would block forever in sftp_init(), so reject the request instead.
        if Sys.iswindows()
            @error "The Demo server doesn't support SFTP on Windows because libssh doesn't implement the SFTP server API there"
            return false
        end

        ptr = lib.sftp_server_new(session, sshchan)
        if ptr == C_NULL
            @error "Call to lib.sftp_server_new() failed"
            return false
        end

        owning_sshchan = find_unclaimed_channel(client, sshchan)
        client.sftp_session = ptr
        client.channel_callbacks.on_data = on_sftp_data

        push!(client.channel_operations, SftpOperation(ptr, owning_sshchan))

        return true
    end

    return false
end

function on_sftp_data(session, sshchan, data, is_stderr, client)

    ret = lib.sftp_channel_default_data_callback(session, sshchan,
                                                 pointer(data), length(data),
                                                 is_stderr,
                                                 Ref(Ptr{Cvoid}(client.sftp_session)))
    _add_log_event!(client, :channel_sftp_data, "$(length(data)) bytes received, $(ret) bytes processed")

    return ret
end

mutable struct SftpOperation
    sftp_session::Union{lib.sftp_session, Nothing}
    sshchan::SshChannel
end

getchannels(op::SftpOperation) = [op.sshchan]

function Base.close(op::SftpOperation; defer_channel_close=true)
    if !isnothing(op.sftp_session)
        lib.sftp_server_free(op.sftp_session)
        op.sftp_session = nothing
    end

    if defer_channel_close
        defer_close(op.sshchan)
    else
        close(op.sshchan; allow_fail=true)
    end
end

