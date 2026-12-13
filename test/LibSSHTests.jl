module LibSSHTests

__revise_mode__ = :eval

import Sockets: listen, accept, IPv4, localhost

import Aqua
import Literate
import CURL_jll: curl
import OpenSSH_jll
import ReTest: @testset, @test, @test_throws, @test_nowarn, @test_broken, @test_logs

import LibSSH as ssh
import LibSSH.PKI as pki
import LibSSH: lib, KbdintPrompt, DemoServer


curl_cmd = `$(curl()) --no-progress-meter`
username() = Sys.iswindows() ? ENV["USERNAME"] : ENV["USER"]
keygen(privkey; passphrase="") = run(`$(OpenSSH_jll.ssh_keygen()) -t ed25519 -N $passphrase -f $privkey -q`)
function sshkeygen(privkey_path; passphrase="")
    pubkey_path = privkey_path * ".pub"
    keygen(privkey_path; passphrase)
    pubkey = ssh.PKI.import_pubkey_file(pubkey_path)
    privkey = ssh.PKI.import_privkey_file(privkey_path; passphrase)
    return privkey, pubkey
end

const HTTP_200 = "HTTP/1.1 200 OK\r\n\r\n"

# Dummy HTTP server that only responds 200 to requests
function http_server(f::Function, port)
    start_event = Base.Event()
    server = listen(IPv4(0), port)
    t = Threads.@spawn while isopen(server)
        notify(start_event)
        local sock
        try
            sock = accept(server)
        catch ex
            if ex isa Base.IOError
                break
            else
                rethrow()
            end
        end

        # Wait for any request, doesn't matter what
        data = readavailable(sock)
        if !isempty(data)
            write(sock, HTTP_200)
        end

        closewrite(sock)
        close(sock)
    end
    errormonitor(t)

    wait(start_event)
    try
        f()
    finally
        close(server)
        wait(t)
    end
end

# Helper function to start a DemoServer and create a session connected to it
function demo_server_with_session(f::Function, port, args...;
                                  timeout=10,
                                  kill_timeout=3,
                                  password="foo",
                                  log_verbosity=lib.SSH_LOG_NOLOG,
                                  kwargs...)
    demo_server = DemoServer(port, args...; password, timeout, kill_timeout, kwargs...) do
        # Create a session
        session = ssh.Session("127.0.0.1", port; log_verbosity)
        @test ssh.isconnected(session)
        @test ssh.userauth_password(session, password) == ssh.AuthStatus_Success

        try
            f(session)
        finally
            ssh.disconnect(session)
            close(session)
        end
    end

    return demo_server
end

function demo_server_with_sftp(f::Function, args...; kwargs...)
    demo_server = demo_server_with_session(args...; kwargs...) do session
        # Create an SFTP session
        sftp = ssh.SftpSession(session)

        try
            f(sftp)
        finally
            close(sftp)
        end
    end

    return demo_server
end

@testset "CloseableCondition" begin
    cond = ssh.CloseableCondition()
    @test isopen(cond)

    # Test that normal waiting works
    t = Threads.@spawn @lock cond wait(cond)
    @test timedwait(() -> istaskstarted(t), 5) == :ok
    @test_throws ConcurrencyViolationError notify(cond)
    @lock cond notify(cond)
    @test timedwait(() -> istaskdone(t), 5) == :ok

    # Test that closing works
    t = Threads.@spawn @lock cond wait(cond)
    @test timedwait(() -> istaskstarted(t), 5) == :ok
    @lock cond close(cond)
    @test timedwait(() -> istaskdone(t), 5) == :ok
    @test current_exceptions(t)[1][1] isa InvalidStateException

    # We shouldn't be able to wait on a closed condition
    @test_throws InvalidStateException wait(cond)
end

@testset "Server" begin
    hostkey = joinpath(@__DIR__, "ed25519_test_key")

    @testset "Initialization and finalizing" begin
        # We shouldn't be able to create a server without some kind of key
        @test_throws ArgumentError ssh.Bind(2222)
        # We also shouldn't be able to pass multiple keys
        @test_throws ArgumentError ssh.Bind(2222; hostkey=hostkey,
                                            key=pki.generate(pki.KeyType_rsa))

        server = ssh.Bind(2222; hostkey)

        # Smoke test
        show(IOBuffer(), server)

        # Unsetting a ssh_bind option shouldn't be allowed
        @test_throws ArgumentError server.port = nothing

        @test ssh.get_error(server) == ""

        # Binding fails at construction if the port is already in use (`server`
        # is still listening on 2222 here). Using an imported `key` also exercises
        # the error path's guard against double-freeing the key. Not on Windows,
        # where libssh's SO_REUSEADDR lets the second bind succeed.
        if !Sys.iswindows()
            @test_throws ssh.LibSSHException ssh.Bind(2222; key=pki.generate(pki.KeyType_ed25519))
        end

        # Basic listener test
        t = errormonitor(Threads.@spawn ssh.listen(Returns(nothing), server))
        ssh.defer_close(server)
        wait(t)
        close(server)

        finalize(server)
        @test server.ptr == nothing

        # Getting an error from a closed Bind should fail
        @test_throws ArgumentError ssh.get_error(server)
    end
    @info "Finished: Server / Initialization and finalizing"

    @testset "SessionEvent" begin
        demo_server_with_session(2222; timeout=5, verbose=false) do session
            event = ssh.SessionEvent(session)

            # Smoke test
            show(IOBuffer(), event)

            @test event.ptr isa lib.ssh_event

            close(event)
            @test isnothing(event.ptr)

            event = ssh.SessionEvent(session)
            finalize(event)
            @test isnothing(event.ptr)
        end
    end
    @info "Finished: Server / SessionEvent"

    # Helper function to set up an `ssh` command. Slightly ugly workaround to
    # set the necessary environment variables comes from:
    # https://github.com/JuliaLang/julia/issues/39282
    # Also note that we set `-F none` to disabling reading user config files.
    openssh_cmd = OpenSSH_jll.ssh()
    ssh_args = `-F none -o NoHostAuthenticationForLocalhost=yes -p 2222`
    passwordless_ssh_cmd(cmd::Cmd) = ignorestatus(Cmd(`$(openssh_cmd.exec) $(ssh_args) $cmd`; env=openssh_cmd.env))

    # We supply the password through SSH_ASKPASS
    askpass = joinpath(mktempdir(), Sys.iswindows() ? "askpass.bat" : "askpass.sh")
    if Sys.iswindows()
        write(askpass, "@echo bar\r\n")
    else
        write(askpass, "#!/bin/sh\necho bar\n")
        chmod(askpass, 0o755)
    end
    askpass_env = ("SSH_ASKPASS" => askpass, "SSH_ASKPASS_REQUIRE" => "force")
    ssh_cmd(cmd::Cmd) = addenv(passwordless_ssh_cmd(cmd), askpass_env...)

    # These tests rely on a POSIX shell on the server side
    if !Sys.iswindows()
        @testset "Command execution" begin
            DemoServer(2222; password="bar", verbose=false) do
                # Test exitcodes
                @test run(ssh_cmd(`foo@localhost exit 0`)).exitcode == 0
                @test run(ssh_cmd(`foo@localhost exit 42`)).exitcode == 42

                # Test passing environment variables
                cmd_out = IOBuffer()
                cmd = ssh_cmd(`foo@localhost -o SendEnv=foo echo \$foo`)
                cmd = addenv(cmd, "foo" => "bar")
                cmd_result = run(pipeline(cmd; stdout=cmd_out))

                @test strip(String(take!(cmd_out))) == "bar"

                # Test writing data to stdin
                read_cmd = "read var && echo \$var"
                cmd_out = IOBuffer()
                open(ssh_cmd(`foo@localhost $read_cmd`), cmd_out; write=true) do io
                    write(io, "foo\n")
                end
                @test String(take!(cmd_out)) == "foo\n"

                # Test allocating a PTY
                if Sys.islinux()
                    @test startswith(readchomp(ssh_cmd(`-tt foo@localhost tty`)), "/dev/pts/")
                end
            end
        end
        @info "Finished: Server / Command execution"
    end

    @testset "allow_auth_none" begin
        DemoServer(2222; auth_methods=[ssh.AuthMethod_None], allow_auth_none=true) do
            @test readchomp(passwordless_ssh_cmd(`foo@localhost whoami`)) == username()
        end
    end
    @info "Finished: Server / allow_auth_none"

    @testset "Public key authentication" begin
        pubkey_ssh_cmd(cmd::Cmd, privkey) = ignorestatus(Cmd(`$(openssh_cmd.exec) $(ssh_args) -i $privkey -o IdentitiesOnly=yes $cmd`;
                                                             env=openssh_cmd.env))

        mktempdir() do tmpdir
            # Generate a fresh key pair with ssh-keygen
            privkey = joinpath(tmpdir, "id_ed25519")
            pubkey = privkey * ".pub"
            keygen(privkey)
            authorized_keys = [ssh.PKI.import_pubkey_file(pubkey)]

            # Test with a good key
            demo_server, _ = DemoServer(2222;
                                        auth_methods=[ssh.AuthMethod_None, ssh.AuthMethod_PublicKey],
                                        authorized_keys) do
                @test readchomp(pubkey_ssh_cmd(`foo@localhost whoami`, privkey)) == username()
            end

            client = demo_server.clients[1]
            @test client.authenticated
            @test haskey(client.callback_log, :auth_pubkey)

            # Test with a bad key
            bad_privkey = joinpath(tmpdir, "bad")
            keygen(bad_privkey)
            # wrong_cmd(cmd::Cmd) = ignorestatus(Cmd(`$(openssh_cmd.exec) $(ssh_args) -i $wrong_priv -o IdentitiesOnly=yes -o BatchMode=yes $cmd`; env=openssh_cmd.env))
            DemoServer(2222;
                       auth_methods=[ssh.AuthMethod_PublicKey],
                       authorized_keys) do
                proc = run(pubkey_ssh_cmd(`foo@localhost whoami`, bad_privkey))
                @test proc.exitcode != 0
            end

            # ArgumentError when AuthMethod_PublicKey is enabled without keys
            @test_throws ArgumentError DemoServer(2222; auth_methods=[ssh.AuthMethod_PublicKey])
        end
    end
    @info "Finished: Server / Public key authentication"

    # These rely on a POSIX shell too
    if !Sys.iswindows()
        @testset "Password authentication and session channels" begin
            # More complicated test, where we run a command and check the output
            demo_server, _ = DemoServer(2222; password="bar") do
                cmd_out = IOBuffer()
                cmd = ssh_cmd(`foo@localhost whoami`)
                cmd_result = run(pipeline(cmd; stdout=cmd_out))

                @test cmd_result.exitcode == 0
                @test strip(String(take!(cmd_out))) == username()
            end

            client = demo_server.clients[1]
            logs = client.callback_log

            # Smoke tests
            show(IOBuffer(), demo_server)
            show(IOBuffer(), client)

            # Check that the authentication methods were called
            @test logs[:auth_none] == [true]
            @test logs[:auth_password] == [("foo", "bar")]
            @test client.authenticated

            # And a command was executed
            @test typeof.(client.channel_operations) == [ssh.CommandExecutor]

            # Make sure that it can handle errors too
            DemoServer(2222; password="bar") do
                cmd = ssh_cmd(`foo@localhost exit 42`)
                cmd_result = run(pipeline(ignorestatus(cmd)))
                @test cmd_result.exitcode == 42
            end
        end
        @info "Finished: Server / Password authentication and session channels"

        @testset "Direct port forwarding" begin
            # Test the dummy HTTP server we'll use later
            http_server(9090) do
                @test run(`$(curl_cmd) localhost:9090`).exitcode == 0
            end

            # Test direct port forwarding
            demo_server, _ = DemoServer(2222; password="bar") do
                mktempdir() do tmpdir
                    tmpfile = joinpath(tmpdir, "foo")

                    # Start a client and wait for it
                    cmd = ssh_cmd(`-L 8080:localhost:9090 foo@localhost "touch $tmpfile; while [ -f $tmpfile ]; do sleep 0.1; done"`)
                    ssh_process = run(cmd; wait=false)
                    if timedwait(() -> isfile(tmpfile), 5) == :timed_out
                        error("Timeout waiting for sentinel file $tmpfile to be created")
                    end

                    # At this point the client will be listening on port 8080, so we make a
                    # request to trigger a forward request to the server. Note that the
                    # client only requests a port forward when it accepts a connection
                    # on the listening port, so we only need the HTTP server running
                    # while we're making the request.
                    http_server(9090) do
                        curl_process = run(ignorestatus(`$(curl_cmd) localhost:8080`))
                        @test curl_process.exitcode == 0
                    end

                    # Afterwards we close the client and cleanup
                    rm(tmpfile)
                    wait(ssh_process)
                end
            end

            client = demo_server.clients[1]
            @test client.callback_log[:channel_open_direct_tcpip] == [("localhost", 9090)]
        end
        @info "Finished: Server / Direct port forwarding"
    end

    # Only linux has `expect`
    if Sys.islinux()
        @testset "Keyboard-interactive authentication" begin
            demo_server, _ = DemoServer(2222; auth_methods=[ssh.AuthMethod_Interactive]) do
                # Run the script
                script_path = joinpath(@__DIR__, "interactive_ssh.sh")
                proc = run(`expect -f $script_path`; wait=false)
                wait(proc)
            end

            client = demo_server.clients[1]

            # Check that authentication succeeded
            @test client.authenticated

            # And the command was executed
            @test client.callback_log[:channel_exec_request] == ["'whoami'"]
        end
        @info "Finished: Server / Keyboard-interactive authentication"
    end

    # These rely on a POSIX shell too
    if !Sys.iswindows()
        @testset "Multiple connections" begin
            demo_server, _ = DemoServer(2222; password="bar") do
                run(ssh_cmd(`foo@localhost exit 0`))
                run(ssh_cmd(`foo@localhost exit 0`))
            end
            @test length(demo_server.clients) == 2
        end
        @info "Finished: Server / Multiple connections"

        openssh_sftp = OpenSSH_jll.sftp()
        sftp_cmd(cmd::Cmd) = addenv(ignorestatus(Cmd(`$(openssh_sftp.exec) -S $(openssh_cmd.exec[1]) -F none -o NoHostAuthenticationForLocalhost=yes -P 2222 $cmd`;
                                                     env=openssh_sftp.env)),
                                    askpass_env...)

        @testset "SFTP" begin
            DemoServer(2222; verbose=false, log_verbosity=ssh.SSH_LOG_NOLOG, password="bar") do
                mktempdir() do tmpdir
                    src = joinpath(tmpdir, "foo")
                    dest = joinpath(tmpdir, "bar")
                    touch(src)

                    proc = run(sftp_cmd(`localhost:$(src) $(dest)`))
                    @test success(proc)
                    @test isfile(dest)
                end
            end
        end
        @info "Finished: Server / SFTP"
    end

    # Test that the DemoServer cleans up lingering sessions
    server_task = Threads.@spawn DemoServer(2222; password="foo") do
        ssh.Session("127.0.0.1", 2222; auto_connect=false)
    end
    @test timedwait(() -> istaskdone(server_task), 5) == :ok
    @test !istaskfailed(server_task)
    _, session = fetch(server_task)
    close(session)
end

@testset "Session" begin
    # Connecting to a nonexistent ssh server should fail. Except on windows,
    # where there's currently a bug in libssh that makes it hang instead.
    if !Sys.iswindows()
        @test_throws ssh.LibSSHException ssh.Session("localhost", 42)
    end

    session = ssh.Session("localhost"; auto_connect=false, log_verbosity=lib.SSH_LOG_NOLOG)
    @test !ssh.isconnected(session)
    @test ssh.get_error(session) == ""

    # Authenticating on an unconnected session should error
    @test_throws ArgumentError ssh.userauth_none(session)

    # We shouldn't be able to close a non-owning session
    non_owning_session = ssh.Session(session.ptr; own=false)
    @test_throws ArgumentError close(non_owning_session)

    # show() on a non-owning session must not make any C calls (those would
    # otherwise go through the owning session's actor and throw).
    @test occursin("non-owning", sprint(show, non_owning_session))

    @testset "Setting options" begin
        # Test initial settings
        @test session.user == username()
        @test session.port == 22
        @test session.host == "localhost"
        @test session.log_verbosity == lib.SSH_LOG_NOLOG

        # Test explicitly setting options with getproperty()/setproperty!()
        session.port = 10
        @test session.port == 10
        session.user = "foo"
        @test session.user == "foo"
        session.host = "quux"
        @test session.host == "quux"
        @test_throws ErrorException session.foo
        session.ssh_dir = "/tmp"
        @test session.ssh_dir == "/tmp"
        session.known_hosts = "/tmp/foo"
        @test session.known_hosts == "/tmp/foo"
        session.gssapi_server_identity = "foo.com"
        @test session.gssapi_server_identity == "foo.com"
        @test session.fd == ssh._socketfd(-1)
        session.process_config = false
        @test !session.process_config

        # Test setting an initial user
        ssh.Session("localhost"; user="foo", auto_connect=false) do session2
            @test session2.user == "foo"
        end
    end
    @info "Finished: Session / Setting options"

    # Test close() and wait()
    waiter = Threads.@spawn wait(session)
    close(session)
    @test isnothing(session.ptr)
    @test !isassigned(session)
    @test !isopen(session)

    # wait() should throw when the session is closed
    @test timedwait(() -> istaskdone(waiter), 5) == :ok
    @test current_exceptions(waiter)[1][1] isa InvalidStateException

    # And we shouldn't be able to wait on a closed session
    @test_throws InvalidStateException wait(session)

    # Session has no finalizer — must be closed explicitly
    session2 = ssh.Session("localhost"; auto_connect=false)
    @test isopen(session2)
    close(session2)
    @test !isopen(session2)

    # Test initializing with a socket instead of a port. We do this by setting
    # up two dummy servers, the one on port 2222 is what we want to connect to
    # and the one on port 2223 is the simulated jump host we have to go
    # through. It has to be done this way because we only know whether setting
    # the socket worked after connecting.
    demo_server_with_session(2222) do server_session
        demo_server_with_session(2223; verbose=false) do jump_session
            # Make the jump session forward the desired server port and connect
            # to it directly by its socket.
            ssh.Forwarder(jump_session, "localhost", 2222) do forwarder
                client_session = ssh.Session("localhost"; socket=forwarder.out)
                @test ssh.isconnected(client_session)
                @test client_session.fd == Base._fd(forwarder.out)
                close(client_session)
            end
        end
    end

    @testset "Password authentication" begin
        # Test connecting to a server and doing password authentication
        DemoServer(2222; password="foo") do
            session = ssh.Session(localhost, 2222)

            # The server uses a fake key so it should definitely fail verification
            @test_throws ssh.HostVerificationException ssh.is_known_server(session)

            # We should be able to get the public key
            pubkey = ssh.get_server_publickey(session)
            @test isassigned(pubkey)

            @test ssh.isconnected(session)
            @test ssh.userauth_password(session, "foo") == ssh.AuthStatus_Success

            ssh.disconnect(session)
            close(session)
        end
    end
    @info "Finished: Session / Password authentication"

    @testset "Public key authentication" begin
        mktempdir() do tmpdir
            # Generate a fresh key pair with ssh-keygen
            privkey_path = joinpath(tmpdir, "id_ed25519")
            privkey, pubkey = sshkeygen(privkey_path; passphrase="bar")
            @test_throws ssh.LibSSHException badkey = ssh.PKI.import_privkey_file(privkey_path; passphrase="foo")
            # Test with a good key with passphrase
            DemoServer(2222; auth_methods=[ssh.AuthMethod_None, ssh.AuthMethod_PublicKey], authorized_keys=[pubkey]) do
                ssh.Session(localhost, 2222) do session
                    @test ssh.isconnected(session)
                    @test_throws ssh.LibSSHException ssh.userauth_publickey(session, privkey_path; passphrase="foo")
                    @test ssh.userauth_publickey(session, privkey_path; passphrase="bar") == ssh.AuthStatus_Success
                end
                ssh.Session(localhost, 2222) do session
                    @test ssh.isconnected(session)
                    @test ssh.userauth_publickey(session, privkey) == ssh.AuthStatus_Success
                end
            end
        end
    end
    @info "Finished: Session / Public key authentication"

    @testset "Keyboard-interactive authentication" begin
        DemoServer(2222; auth_methods=[ssh.AuthMethod_Interactive]) do
            session = ssh.Session(localhost, 2222)
            @test ssh.isconnected(session)

            @test ssh.userauth_kbdint(session) == ssh.AuthStatus_Info
            @test ssh.userauth_kbdint_getprompts(session) == [KbdintPrompt("Password: ", true),
                                                              KbdintPrompt("Token: ", true)]

            # This should throw because we're passing the wrong number of answers
            @test_throws ArgumentError ssh.userauth_kbdint_setanswers(session, ["foo"])

            # Test passing incorrect answers
            ssh.userauth_kbdint_setanswers(session, ["foo", "quux"])
            @test ssh.userauth_kbdint(session) == ssh.AuthStatus_Denied

            # And then correct answers
            @test ssh.userauth_kbdint(session) == ssh.AuthStatus_Info
            ssh.userauth_kbdint_setanswers(session, ["foo", "bar"])
            @test ssh.userauth_kbdint(session) == ssh.AuthStatus_Success

            ssh.disconnect(session)
            close(session)
        end
    end
    @info "Finished: Session / Keyboard-interactive authentication"

    @testset "GSSAPI authentication" begin
        DemoServer(2222; auth_methods=[ssh.AuthMethod_GSSAPI_MIC]) do
            session = ssh.Session(localhost, 2222)
            @test ssh.isconnected(session)

            # TODO: figure out how to write proper tests for this. It's a little
            # tricky since we'd need to have Kerberos running and configured
            # correctly. In the meantime, this has been tested manually.
            @test_broken ssh.userauth_gssapi(session) == ssh.AuthStatus_Success

            close(session)
        end
    end
    @info "Finished: Session / GSSAPI authentication"

    session_helper = (f::Function) -> begin
        session = ssh.Session(localhost, 2222)
        @test ssh.isconnected(session)

        mktemp() do path, io
            session.known_hosts = path
            ssh.update_known_hosts(session)

            try
                f(session)
            finally
                close(session)
            end
        end
    end

    @testset "authenticate()" begin
        # Test with password auth
        DemoServer(2222; auth_methods=[ssh.AuthMethod_Password], password="foo") do
            session = ssh.Session(localhost, 2222)
            @test ssh.isconnected(session)

            mktemp() do path, io
                # Use a new hosts file so we don't mess up the users known_hosts file
                session.known_hosts = path

                # Initially the host will be unknown
                @test ssh.authenticate(session) == ssh.KnownHosts_Unknown
                ssh.update_known_hosts(session)

                # Now there should be an entry in the known_hosts file
                @test startswith(read(io, String), "[127.0.0.1]:2222")

                @test ssh.authenticate(session) == ssh.AuthMethod_Password
                @test ssh.authenticate(session; password="bar") == ssh.AuthStatus_Denied
                @test ssh.authenticate(session; password="foo") == ssh.AuthStatus_Success
            end

            close(session)
        end

        # Test with public key auth
        mktempdir() do tmpdir
            # Generate a fresh key pair with ssh-keygen
            privkey_path = joinpath(tmpdir, "id_ed25519")
            privkey, pubkey = sshkeygen(privkey_path; passphrase="bar")
            # Test with a good key with passphrase
            DemoServer(2222; auth_methods=[ssh.AuthMethod_None, ssh.AuthMethod_PublicKey], authorized_keys=[pubkey]) do
                session_helper() do session
                    @test ssh.authenticate(session) == ssh.AuthMethod_PublicKey
                    @test ssh.authenticate(session; privkey) == ssh.AuthStatus_Success
                end
            end
        end

        # Test with keyboard-interactive auth
        DemoServer(2222; auth_methods=[ssh.AuthMethod_Interactive]) do
            session_helper() do session
                @test ssh.authenticate(session) == ssh.AuthMethod_Interactive
                @test ssh.authenticate(session; kbdint_answers=["bar", "foo"]) == ssh.AuthStatus_Denied
                @test ssh.authenticate(session; kbdint_answers=["foo", "bar"]) == ssh.AuthStatus_Success
            end
        end
    end
    @info "Finished: Session / authenticate()"
end

@testset "SshChannel" begin
    ssh.Session("localhost"; auto_connect=false) do session
        # We shouldn't be able to create a channel on an unconnected session
        @test_throws ArgumentError ssh.SshChannel(session)
    end

    @testset "Creating/closing channels" begin
        # Test creating and closing channels
        demo_server_with_session(2222) do session
            # Create a channel
            sshchan = ssh.SshChannel(session)
            @test @lock(session.closeables, only(session.closeables[])) === sshchan

            # Create a non-owning channel and make sure that we can't close it
            non_owning_sshchan = ssh.SshChannel(sshchan.ptr; own=false)
            @test_throws ArgumentError close(non_owning_sshchan)

            # We shouldn't be able to create a channel from a non-owning session
            non_owning_session = ssh.Session(session.ptr; own=false)
            @test_throws ArgumentError ssh.SshChannel(non_owning_session)

            close(sshchan)
            @test isnothing(sshchan.ptr)
            @test @lock(session.closeables, isempty(session.closeables[]))
        end

        # SshChannel has no finalizer — must be closed explicitly
        demo_server_with_session(2222) do session
            sshchan = ssh.SshChannel(session)
            @test isassigned(sshchan)
            close(sshchan)
            @test !isassigned(sshchan)
            @test @lock(session.closeables, isempty(session.closeables[]))
        end
    end
    @info "Finished: SshChannel / Creating/closing channels"

    @testset "Command execution" begin
        demo_server_with_session(2222) do session
            # Smoke test
            process = run(`whoami`, session; print_out=false)
            @test success(process)
            @test chomp(String(process.out)) == username()

            # Check that we read stderr as well as stdout
            process = run(ignorestatus(`thisdoesntexist`), session; print_out=false)
            @test process.exitcode == 127
            @test !isempty(String(process.out))

            # Test Base methods
            @test readchomp(`echo foo`, session) == "foo"
            @test success(`whoami`, session)

            # Check that commands with quotes are properly escaped
            @test readchomp(`echo 'foo bar'`, session) == "foo bar"

            # Test setting environment variables
            cmd = setenv(`echo \$foo`, "foo" => "bar")
            @test readchomp(cmd, session) == "bar"

            # Test command failure
            @test_throws ssh.SshProcessFailedException run(`foo`, session)

            # Test passing a String instead of a Cmd
            @test readchomp("echo foo", session) == "foo"

            # Test interacting with a command through open()
            open("read x && echo \$x", session) do process
                write(process, "foo\n")
                @test readline(process) == "foo"
                @test eof(process)
            end

            if Sys.islinux()
                # Test running a command in a PTY and resizing it
                open("echo \$TERM && stty size && read x && stty size", session; pty=true, cols=100, rows=30) do process
                    @test strip(readline(process)) == "xterm-256color"
                    @test strip(readline(process)) == "30 100"
                    ssh.change_pty_size(process, 120, 40)
                    write(process, "\n")
                    @test strip(read(process, String)) == "40 120"
                end

                # Closing the process should hang up the command
                process = open("echo \$\$ && exec sleep 1000", session; pty=true)
                pid = parse(Int, strip(readline(process)))
                close(process)
                @test !process_running(process)
                @test timedwait(() -> !isdir("/proc/$(pid)"), 5) == :ok
            end

            sshchan = ssh.SshChannel(session)
            close(sshchan)
            @test_throws ArgumentError ssh.channel_request_send_exit_status(sshchan, 0)
        end
    end
    @info "Finished: SshChannel / Command execution"

    @testset "Direct port forwarding" begin
        # Smoke test
        demo_server_with_session(2222) do session
            forwarder = ssh.Forwarder(session, 8080, "localhost", 9090)
            close(forwarder)
        end

        # Test forwarding to a port
        demo_server_with_session(2222) do session
            ssh.Forwarder(session, 8080, "localhost", 9090) do forwarder
                # Smoke test
                show(IOBuffer(), forwarder)

                http_server(9090) do
                    curl_proc = run(ignorestatus(`$(curl_cmd) localhost:8080`); wait=false)
                    try
                        wait(curl_proc)
                    finally
                        kill(curl_proc)
                    end

                    @test curl_proc.exitcode == 0
                end
            end
        end

        # Test multiple concurrent clients through a port forwarder
        demo_server_with_session(2222) do session
            ssh.Forwarder(session, 8080, "localhost", 9090) do forwarder
                http_server(9090) do
                    n_clients = 10
                    procs = map(1:n_clients) do _
                        run(ignorestatus(`$(curl_cmd) localhost:8080`); wait=false)
                    end

                    for proc in procs
                        try
                            wait(proc)
                        finally
                            kill(proc)
                        end
                        @test proc.exitcode == 0
                    end
                end
            end
        end

        # Test forwarding to a socket.
        # Note: http_server must start before Forwarder, because the server-side
        # Forwarder connects to port 9090 during channel open.
        demo_server_with_session(2222) do session
            http_server(9090) do
                ssh.Forwarder(session, "localhost", 9090) do forwarder
                    # Smoke test
                    show(IOBuffer(), forwarder)

                    socket = forwarder.out
                    write(socket, "foo")
                    @test read(socket, String) == HTTP_200
                end
            end
        end
    end
    @info "Finished: SshChannel / Direct port forwarding"
end

@testset "SFTP" begin
    if Sys.iswindows()
        # libssh doesn't implement the SFTP server API on Windows (the whole
        # implementation in src/sftpserver.c is inside a `#ifndef _WIN32`, and the
        # Windows stubs return SSH_ERROR unconditionally), so the DemoServer can't
        # serve SFTP there and every one of these testsets would hang.
        @warn "Skipping SFTP tests on windows"
        return
    end

    @testset "Initialization and finalizing" begin
        demo_server_with_session(2222; verbose=false) do session
            # session.log_verbosity = ssh.SSH_LOG_TRACE
            sftp = ssh.SftpSession(session)

            # Test state after creation
            @test lib.ssh_is_blocking(session) == 0
            @test sftp.ptr isa lib.sftp_session
            @test isassigned(sftp)
            @test ssh.get_error(sftp) == ssh.SftpError_Ok
            @test Base.unsafe_convert(lib.sftp_session, sftp) isa lib.sftp_session

            # And after closing
            close(sftp)
            @test isnothing(sftp.ptr)
            @test !isassigned(sftp)
            @test_throws ArgumentError ssh.get_error(sftp)
            @test_throws ArgumentError Base.unsafe_convert(lib.sftp_session, sftp)

            # Closing twice shouldn't cause an error
            close(sftp)

            # Test the do-constructor
            ssh.SftpSession(session) do sftp
                @test isopen(sftp)
            end

            # We shouldn't be able to create an SftpSession from a closed Session
            close(session)
            @test_throws ArgumentError ssh.SftpSession(session)
        end
    end
    @info "SFTP / Initilization and finalizing"

    @testset "SftpException" begin
        demo_server_with_sftp(2222) do sftp
            # Just smoke tests to make sure there's no obvious mistakes
            ex = ssh.SftpException("foo", sftp)
            show(IOBuffer(), ex)

            mktemp() do path, io
                open(path, sftp) do file
                    ex = ssh.SftpException("foo", file)
                    show(IOBuffer(), ex)
                end
            end
        end
    end
    @info "SFTP / SftpException"

    @testset "Opening" begin
        # Test opening
        demo_server_with_sftp(2222; verbose=false) do sftp
            mktempdir() do tmpdir
                # Opening a file that doesn't exist should throw
                bad_file = joinpath(tmpdir, "no")
                @test_throws ssh.SftpException open(bad_file, sftp)

                # Create a dummy file
                good_file = joinpath(tmpdir, "foo")
                write(good_file, "foo")

                # Opening it should work
                file = open(good_file, sftp)

                @test file.ptr isa lib.sftp_file
                @test isassigned(file)
                @test isopen(file)
                @test isreadable(file)
                @test isreadonly(file)
                @test !iswritable(file)

                @test position(file) == 0
                seek(file, 1)
                @test position(file) == 1

                close(file)
                @test !isassigned(file)
                @test !isopen(file)
                @test !isreadable(file)
                @test_throws ArgumentError position(file)
                @test_throws ArgumentError seek(file, 0)

                # Test append mode, which doesn't have native support
                file = open(good_file, sftp; append=true)
                @test position(file) == 3
                @test iswritable(file)

                # Test the do-constructor
                ret = open(good_file, sftp) do file
                    @test isopen(file)

                    42
                end
                @test ret == 42

                # We shouldn't be able to open a file with a closed SftpSession
                close(sftp)
                @test_throws ArgumentError open(good_file, sftp)
            end
        end
    end
    @info "SFTP / Opening"

    @testset "Reading" begin
        # Test reading
        demo_server_with_sftp(2222; verbose=false) do sftp
            # sftp.session.log_verbosity = ssh.SSH_LOG_TRACE
            mktemp() do path, io
                # Test reading an empty file
                file = open(path, sftp)
                @test read(file) == UInt8[]

                # Read a file that's smaller than the server limit for a single
                # request.
                msg = "foo"
                limits = ssh.get_limits(sftp)
                @assert length(msg) < limits.max_read_length
                write(path, msg)

                @test read(file) == collect(UInt8, msg)
                @test position(file) == 3
                seekstart(file)
                @test read(file, String) == msg

                # Test behaviour when we aren't at the beginning of the file
                data = rand(UInt8, 10)
                write(path, data)
                seek(file, 5)
                @test read(file) == data[6:end]

                # Test reading a file larger than the server limit for a single
                # request.
                data = rand(UInt8, limits.max_read_length + 1)
                write(path, data)
                seekstart(file)
                @test read(file) == data

                # A short read (buffer larger than the file) must truncate `out`
                # to the bytes actually read, not return uninitialized memory.
                small = UInt8[0xaa, 0xbb, 0xcc]
                write(path, small)
                seekstart(file)
                out = Vector{UInt8}(undef, 64)
                @test read!(file, out) === out
                @test out == small

                # A file that is larger than a single request but still shorter
                # than the buffer should also truncate the buffer.
                data = rand(UInt8, limits.max_read_length + 1)
                write(path, data)
                seekstart(file)
                out = Vector{UInt8}(undef, 2 * (limits.max_read_length + 1))
                @test read!(file, out) === out
                @test out == data

                # Reading into an oversized buffer from an empty file truncates
                # to zero bytes.
                write(path, UInt8[])
                seekstart(file)
                out = Vector{UInt8}(undef, 64)
                @test read!(file, out) === out
                @test isempty(out)

                # Shouldn't be able to read from a closed file
                close(file)
                @test_throws ArgumentError read(file)

                # Test reading by passing just a filename
                write(path, msg)
                @test read(path, sftp, String) == msg
            end
        end
    end
    @info "SFTP / Reading"

    @testset "Writing" begin
        # Test writing
        demo_server_with_sftp(2222) do sftp
            # sftp.session.log_verbosity = ssh.SSH_LOG_PROTOCOL

            mktempdir() do tmpdir
                path = joinpath(tmpdir, "foo")
                file = open(path, sftp; write=true, mode=0o600)

                # When we open a file for writing Base.open_flags() defaults to
                # setting `create=true`, so the file should exist.
                @test file.flags.create
                @test isfile(path)
                # Also test that the mode is set correctly
                @test 0o777 & filemode(path) == 0o600

                # Simple test
                msg = "foo"
                @test write(file, collect(UInt8, msg)) == 3
                @test read(path, String) == msg

                # Test writing strings directly, which should work without
                # copying because we support writing DenseVector's and use
                # codeunits().
                @test write(file, "foo") == 3
                # Also tests writing from somewhere other than the beginning of the file
                @test read(path, String) == "foofoo"

                # Test writing data larger than the server limit for a single request
                limits = ssh.get_limits(sftp)
                data = rand(UInt8, limits.max_write_length + 1)
                seekstart(file)
                @test write(file, data) == length(data)
                @test read(path) == data

                # Writing a DenseVector whose element type is wider than UInt8
                # must send the array's actual bytes, not read out of bounds.
                wide = Int32[1, 2, 3, 4]
                seekstart(file)
                @test write(file, wide) == sizeof(wide)
                @test read(path)[1:sizeof(wide)] == collect(reinterpret(UInt8, wide))

                # Shouldn't be able to write to a closed file
                close(file)
                @test_throws ArgumentError write(file, data)
            end
        end
    end
    @info "SFTP / Writing"

    @testset "Misc" begin
        demo_server_with_sftp(2222; verbose=false) do sftp
            # Extensions
            @test ssh.get_extensions(sftp) isa Dict
            @test !isempty(ssh.get_extensions(sftp))

            @test ssh.get_limits(sftp).max_read_length > 0

            # Unfortunately our demo server doesn't support the home-directory
            # extension.
            @test_throws ErrorException homedir(sftp)

            # Test stat()
            mktemp() do path, io
                # stat()'ing a non-existent file should fail
                @test_throws ssh.SftpException stat(path * "_bad", sftp)

                attrs = stat(path, sftp)
                @test isassigned(attrs)
                @test attrs.size == 0

                # Smoke test for Base.show()
                show(IOBuffer(), attrs)

                write(io, "foo")
                flush(io)

                attrs = stat(path, sftp)
                @test attrs.size == 3

                # Not entirely sure why, but the demo server won't return any strings
                @test attrs.name == ""
                @test attrs.extended_type == ""

                # Test the finalizer
                finalize(attrs)
                @test !isassigned(attrs)
            end

            # Test the different `is*()` functions
            mktemp() do path, io
                @test ispath(path, sftp)
                @test isfile(path, sftp)
                @test !isdir(path, sftp)
                @test !issocket(path, sftp)
                @test !islink(path, sftp)
                @test !isblockdev(path, sftp)
                @test !ischardev(path, sftp)
                @test !isfifo(path, sftp)
            end

            mktempdir() do tmpdir
                @test ispath(tmpdir, sftp)
                @test !isfile(tmpdir, sftp)
                @test isdir(tmpdir, sftp)

                # They should not throw an exception on non-existent files
                @test !isfile(joinpath(tmpdir, "foo"), sftp)
                @test !ispath(joinpath(tmpdir, "foo"), sftp)
            end

            # Test readdir()
            mktempdir() do tmpdir
                # Test reading an empty directory
                @test isempty(readdir(tmpdir, sftp))

                # And a non-empty directory
                write(joinpath(tmpdir, "foo"), "foo")
                write(joinpath(tmpdir, "bar"), "bar")

                @test readdir(tmpdir, sftp) == ["bar", "foo"]
                @test readdir(tmpdir, sftp; join=true) == [joinpath(tmpdir, "bar"), joinpath(tmpdir, "foo")]
                @test readdir(tmpdir, sftp; only_names=false) isa Vector{ssh.SftpAttributes}

                # And a non-existent directory
                @test_throws ssh.SftpException readdir(tmpdir * "_bad", sftp)
            end

            # Test rm()
            mktempdir() do tmpdir
                path = joinpath(tmpdir, "foo")

                # Deleting a non-existent file should fail by default
                @test_throws ssh.SftpException rm(path, sftp)
                # But not if we pass force=true
                rm(path, sftp; force=true)

                # Test deleting a file
                write(path, "foo")
                rm(path, sftp)
                @test !ispath(path)

                # And an empty directory
                mkdir(path)
                rm(path, sftp)
                @test !ispath(path)

                # And a non-empty directory
                mkdir(path)
                touch(joinpath(path, "foo"))
                @test_throws Base.IOError rm(path, sftp)
                rm(path, sftp; recursive=true)
                @test !ispath(path)
            end

            # Test mkdir()
            mktempdir() do tmpdir
                path = joinpath(tmpdir, "foo")
                @test mkdir(path, sftp) == path
                @test isdir(path)

                # Creating a directory that already exists should fail
                @test_throws ssh.SftpException mkdir(path, sftp)
            end

            # Test mkpath()
            mktempdir() do tmpdir
                parent_dir = joinpath(tmpdir, "foo")
                path = joinpath(parent_dir, "bar")

                # Creating a path with no existing files in the name should work
                @test mkpath(path, sftp) == path
                @test isdir(path)

                # But if there's a file already in there we should get an exception
                rm(parent_dir; force=true, recursive=true)
                touch(parent_dir)
                @test_throws ssh.SftpException mkpath(path, sftp)
            end

            # Test chmod()
            mktempdir() do tmpdir
                path = joinpath(tmpdir, "foo")
                touch(path)
                @test chmod(path, sftp, 0o640) == path
                @test filemode(path) & 0o7777 == 0o640

                rm(path)
                @test_throws ssh.SftpException chmod(path, sftp, 0o640)
            end

            # Test mv()
            mktempdir() do tmpdir
                src = joinpath(tmpdir, "foo")
                dst = joinpath(tmpdir, "bar")

                # Trying to move a file that doesn't exist should fail
                @test_throws ssh.SftpException mv(src, dst, sftp)

                # Sadly the demo server doesn't support sftp_rename() yet
                touch(src)
                @test_throws ssh.SftpException mv(src, dst, sftp)
                @test_broken !isfile(src)
                @test_broken isfile(dst)

                # Even though it will fail when doing the rename, it should get
                # as far as deleting dst if it already exists.
                touch(dst)
                @test_throws ssh.SftpException mv(src, dst, sftp; force=true)
                @test !ispath(dst)
            end

            close(sftp)

            @test_throws ArgumentError stat("/tmp", sftp)
            @test_throws ArgumentError ssh.get_extensions(sftp)
            @test_throws ArgumentError ssh.get_limits(sftp)
            @test_throws ArgumentError homedir(sftp)
            @test_throws ArgumentError readdir("/tmp", sftp)
            @test_throws ArgumentError rm("/tmp", sftp)
            @test_throws ArgumentError mkdir("/tmp", sftp)
            @test_throws ArgumentError mkpath("/tmp", sftp)
            @test_throws ArgumentError mv("foo", "bar", sftp)
        end
    end
    @info "SFTP / Misc"
end

@testset "PKI" begin
    rsa = pki.generate(pki.KeyType_rsa)
    @test pki.key_type(rsa) == pki.KeyType_rsa

    ed = pki.generate(pki.KeyType_ed25519)
    @test !pki.key_cmp(rsa, ed, pki.KeyCmp_Public)
    @test pki.key_cmp(rsa, rsa, pki.KeyCmp_Private)

    # The default hash type should be SHA256 and it should not give any warnings
    sha256_hash = @test_nowarn pki.get_publickey_hash(ed)
    @test length(sha256_hash) == 32

    # But using SHA1 or MD5 should show a warning
    sha1_hash = @test_logs (:warn,) pki.get_publickey_hash(ed, pki.HashType_Sha1)
    @test length(sha1_hash) == 20
    md5_hash = @test_logs (:warn,) pki.get_publickey_hash(ed, pki.HashType_Md5)
    @test length(md5_hash) == 16

    # We should be able to get fingerprints for all hashes without needing to
    # specify the hash type.
    @test startswith(pki.get_fingerprint_hash(sha256_hash), "SHA256:")
    @test startswith(pki.get_fingerprint_hash(sha1_hash), "SHA1:")
    @test startswith(pki.get_fingerprint_hash(md5_hash), "MD5:")

    # But not a fingerprint for a hash with an invalid length
    @test_throws ArgumentError pki.get_fingerprint_hash(rand(UInt8, 33))

    # Test converting the hash buffer to a hex string
    @test replace(ssh.get_hexa(sha256_hash), ":" => "") == bytes2hex(sha256_hash)

    # Test reading from a file
    @test_throws ArgumentError pki.import_pubkey_file("nonexistent.pub")
    @test_throws ArgumentError pki.import_privkey_file("nonexistent")

    mktempdir() do tmpdir
        privkey = joinpath(tmpdir, "test")
        pubkey = "$(privkey).pub"
        keygen(privkey)

        @test pki.import_pubkey_file(pubkey) isa pki.SshKey
        @test pki.import_privkey_file(privkey) isa pki.SshKey

        # Test reading a corrupted public key
        write(pubkey, "foo")
        write(privkey, "bar")
        @test_throws ssh.LibSSHException pki.import_pubkey_file(pubkey)
        @test_throws ssh.LibSSHException pki.import_privkey_file(privkey)
    end
end

@testset "GSSAPI" begin
    @test ssh.Gssapi.isavailable() isa Bool

    # Sadly this is quite lightly tested since it's nontrivial to set up a
    # Kerberos instance and acquire a token etc.
    if ssh.Gssapi.isavailable()
        @test ssh.Gssapi.principal_name() isa Union{String, Nothing}
    else
        @test_throws ErrorException ssh.Gssapi.principal_name()
    end
end

@testset "Utility functions" begin
    @test ssh.lib_version() isa VersionNumber

    if Sys.iswindows()
        # We hardcode the size of the WSAPROTOCOL_INFOW struct, so we test it
        # here by filling a buffer.
        server = listen(localhost, 0)
        try
            fd = Base._fd(server)
            buffer = fill(0xaa, 2 * ssh._WSAPROTOCOL_INFOW_SIZE)
            ret = ccall((:WSADuplicateSocketW, "ws2_32"), stdcall, Cint,
                        (ssh.SocketFD, UInt32, Ptr{Cvoid}),
                        fd, getpid(), buffer)
            @test ret == 0
            @test findlast(!=(0xaa), buffer) <= ssh._WSAPROTOCOL_INFOW_SIZE
        finally
            close(server)
        end
    end

    # Duplicating and closing a socket
    server = listen(localhost, 0)
    try
        dupfd = ssh._dup_socketfd(Base._fd(server))
        @test dupfd isa ssh.SocketFD
        @test dupfd != Base._fd(server)
        @test ssh._close_socketfd(dupfd) == 0
    finally
        close(server)
    end
end

@testset "Examples" begin
    # The examples use the SFTP server, which isn't supported on Windows
    if Sys.iswindows()
        return
    end

    mktempdir() do tempdir
        # Test and generate the examples
        Literate.markdown(joinpath(@__DIR__, "../docs/src/examples.jl"),
                          tempdir;
                          execute=true,
                          flavor=Literate.DocumenterFlavor())
    end

    # Dummy test
    @test true
end

@testset "Aqua.jl" begin
    Aqua.test_all(ssh)
end

end
