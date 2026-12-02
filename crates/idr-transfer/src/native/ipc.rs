//! Local, OS-authenticated IPC between the agent and its CLI.
//!
//! No network listener exists. Only the user running the agent can connect:
//!
//! - Unix: a socket in a `0700` directory; every connection's peer UID must
//!   equal the agent's.
//! - Windows: a named pipe whose DACL grants only the agent's user SID, with
//!   remote (SMB) clients rejected.
//!
//! The protocol is one JSON request per line and one JSON response per line;
//! a connection may carry any number of them (a GUI keeps one open).
//!
//! Clients check the other end too: the server must run as the same user (a
//! pipe name another account created first is refused, not talked to).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch;

/// Requests the CLI sends. Transfer ids are hex strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Send {
        target: String,
        paths: Vec<PathBuf>,
    },
    List,
    Status {
        id: String,
    },
    Pause {
        id: String,
    },
    Resume {
        id: String,
    },
    Cancel {
        id: String,
    },
    RetryFailed {
        id: String,
    },
    Accept {
        id: String,
        out: Option<PathBuf>,
    },
    Reject {
        id: String,
    },
    /// Peers with a bound session now: send targets (Source FQHNs or Target SKIs).
    Peers,
    /// Agent runtime state (ADR-0020). Not the transfer `status`.
    AgentStatus,
    /// Graceful stop requested by a client; the agent drains, then exits 0.
    AgentShutdown,
    /// Keep running with no client attached (background profile).
    AgentKeep {
        on: bool,
    },
    /// Hold this connection as a lease (ADR-0020). The reply is the current
    /// status; after it the agent only pushes `{"event": …}` lines (`status`
    /// on change, `stopping` before an intentional exit) until either side
    /// closes. Closing the connection releases the lease.
    AgentAttach,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    /// Stable error code (e.g. a `TransferErrorKind` string) when `!ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub data: serde_json::Value,
}

impl Response {
    pub fn ok(data: serde_json::Value) -> Self {
        Self {
            ok: true,
            error: None,
            data,
        }
    }

    pub fn err(code: &str) -> Self {
        Self {
            ok: false,
            error: Some(code.to_string()),
            data: serde_json::Value::Null,
        }
    }
}

#[async_trait]
pub trait Handler: Send + Sync {
    async fn handle(&self, req: Request) -> Response;

    /// `agent_attach`: the reply and the events to push for this lease. The
    /// lease lasts while the receiver lives; it is dropped when the client
    /// disconnects. `None` = attaching is not supported here.
    async fn attach(&self) -> Option<(Response, tokio::sync::mpsc::Receiver<serde_json::Value>)> {
        None
    }
}

/// Where an agent listens: `agent` is e.g. `"source-agent"`; `dir` holds the
/// Unix socket (Windows uses a per-user pipe name instead).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcAddr(pub String);

impl IpcAddr {
    pub fn for_agent(agent: &str, dir: &Path) -> io::Result<Self> {
        imp::addr(agent, dir)
    }
}

#[derive(Debug)]
pub enum CallError {
    /// No agent listening (or not ours to talk to).
    Unavailable,
    Io(io::Error),
}

/// One request to the running agent.
pub async fn call(addr: &IpcAddr, req: &Request) -> Result<Response, CallError> {
    let stream = imp::connect(addr)
        .await
        .map_err(|_| CallError::Unavailable)?;
    let (r, mut w) = tokio::io::split(stream);
    let mut line = serde_json::to_vec(req).map_err(|e| CallError::Io(e.into()))?;
    line.push(b'\n');
    w.write_all(&line).await.map_err(CallError::Io)?;
    let mut reader = BufReader::new(r);
    let mut buf = String::new();
    if reader.read_line(&mut buf).await.map_err(CallError::Io)? == 0 {
        return Err(CallError::Unavailable);
    }
    serde_json::from_str(&buf).map_err(|e| CallError::Io(e.into()))
}

const MAX_LINE: usize = 64 * 1024;

async fn write_line<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, v: &T) -> io::Result<()> {
    let mut out = serde_json::to_vec(v).unwrap_or_default();
    out.push(b'\n');
    w.write_all(&out).await
}

/// Push `events` to an attached client until it disconnects or the agent
/// drops the sender. Anything the client sends meanwhile is ignored; its EOF
/// (or a broken pipe) ends the lease.
async fn hold_lease<R, W>(
    reader: &mut BufReader<tokio::io::Take<R>>,
    w: &mut W,
    mut events: tokio::sync::mpsc::Receiver<serde_json::Value>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut sink = String::new();
    loop {
        tokio::select! {
            ev = events.recv() => match ev {
                Some(v) => if write_line(w, &v).await.is_err() { return },
                None => return,
            },
            r = reader.read_line(&mut sink) => {
                if matches!(r, Ok(0) | Err(_)) {
                    return;
                }
                sink.clear();
                reader.get_mut().set_limit(MAX_LINE as u64);
            }
        }
    }
}

async fn serve_conn<S: AsyncRead + AsyncWrite + Unpin>(stream: S, handler: Arc<dyn Handler>) {
    let (r, mut w) = tokio::io::split(stream);
    // One request line may not exceed MAX_LINE.
    let mut reader = BufReader::new(r.take(MAX_LINE as u64));
    let mut buf = String::new();
    loop {
        buf.clear();
        match reader.read_line(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        reader.get_mut().set_limit(MAX_LINE as u64);
        if let Ok(Request::AgentAttach) = serde_json::from_str::<Request>(&buf) {
            let Some((reply, events)) = handler.attach().await else {
                if write_line(&mut w, &Response::err("unsupported"))
                    .await
                    .is_err()
                {
                    return;
                }
                continue;
            };
            if write_line(&mut w, &reply).await.is_ok() {
                hold_lease(&mut reader, &mut w, events).await;
            }
            return;
        }
        let resp = match serde_json::from_str::<Request>(&buf) {
            Ok(req) => {
                // Optional caller context (`"ctx":{"traceparent",...}`, docs/observability/02 §4):
                // the request runs as a child of the GUI's trace; absent or invalid means a new root.
                let ctx = request_ctx(&buf);
                let span = tracing::debug_span!(
                    "agent.ipc.request",
                    "ipc.cmd" = request_name(&req),
                    traceparent = %ctx.traceparent,
                    session_id = %ctx.session_id,
                    operation_id = %ctx.operation_id,
                    transfer_id = %ctx.transfer_id
                );
                tracing::Instrument::instrument(handler.handle(req), span).await
            }
            Err(_) => Response::err("invalid_argument"),
        };
        if write_line(&mut w, &resp).await.is_err() {
            return;
        }
    }
}

/// A claimed IPC endpoint, not yet accepting connections.
pub struct Listener(imp::Listener);

/// Claim `addr`. Fails with [`io::ErrorKind::AddrInUse`] when another agent
/// already serves it, so a second agent for the same profile can exit instead
/// of running without its control endpoint.
pub async fn bind(addr: IpcAddr) -> io::Result<Listener> {
    imp::bind(addr).await.map(Listener)
}

impl Listener {
    /// Serve `handler` until `shutdown` turns true.
    pub async fn serve(
        self,
        handler: Arc<dyn Handler>,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        self.0.serve(handler, shutdown).await
    }
}

/// Serve `handler` at `addr` until `shutdown` turns true.
pub async fn serve(
    addr: IpcAddr,
    handler: Arc<dyn Handler>,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    bind(addr).await?.serve(handler, shutdown).await
}

/// Exclusive claim on an agent's folder, held for the life of the process and
/// released by the OS on exit or crash. Catches two agents on one folder that
/// use different pipe names (a legacy `[ipc]`-less config next to a profile
/// one), which the pipe check alone can't see (ADR-0020).
pub struct DirClaim(#[allow(dead_code)] std::fs::File);

/// Claims `dir/agent.instance.lock`; `AddrInUse` when another process holds it.
pub fn claim_dir(dir: &std::path::Path) -> io::Result<DirClaim> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("agent.instance.lock");
    let mut open = std::fs::OpenOptions::new();
    open.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Share mode 0: nobody else can open the file while it is held.
        open.share_mode(0).open(&path).map(DirClaim).map_err(|e| {
            // ERROR_SHARING_VIOLATION: another agent holds it.
            if e.raw_os_error() == Some(32) {
                in_use(path.display())
            } else {
                e
            }
        })
    }
    #[cfg(unix)]
    {
        let f = open.open(&path)?;
        rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).map_err(
            |e| {
                if e == rustix::io::Errno::WOULDBLOCK {
                    in_use(path.display())
                } else {
                    io::Error::from(e)
                }
            },
        )?;
        Ok(DirClaim(f))
    }
}

fn in_use(detail: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrInUse,
        format!("another agent serves this IPC endpoint ({detail})"),
    )
}

#[cfg(unix)]
mod imp {
    use std::os::unix::fs::PermissionsExt;

    use tokio::net::{UnixListener, UnixStream};

    use super::*;

    pub fn addr(agent: &str, dir: &Path) -> io::Result<IpcAddr> {
        let dir = dir.join("ipc");
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(IpcAddr(
            dir.join(format!("{agent}.sock"))
                .to_string_lossy()
                .into_owned(),
        ))
    }

    pub async fn connect(addr: &IpcAddr) -> io::Result<UnixStream> {
        let s = connect_any(addr).await?;
        // The socket must belong to an agent running as this user.
        if s.peer_cred()?.uid() != rustix::process::getuid().as_raw() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "agent socket owned by another user",
            ));
        }
        Ok(s)
    }

    async fn connect_any(addr: &IpcAddr) -> io::Result<UnixStream> {
        UnixStream::connect(&addr.0).await
    }

    pub struct Listener(UnixListener);

    pub async fn bind(addr: IpcAddr) -> io::Result<Listener> {
        // A live agent answers: never unlink its socket (that would let two
        // agents run for one profile). A stale file from a crash is removed.
        // ponytail: check-then-unlink races two agents starting at once; the
        // SDK serializes starts per profile with `agent.lock` (ADR-0020).
        if connect_any(&addr).await.is_ok() {
            return Err(in_use(&addr.0));
        }
        let _ = std::fs::remove_file(&addr.0);
        let listener = UnixListener::bind(&addr.0)?;
        std::fs::set_permissions(&addr.0, std::fs::Permissions::from_mode(0o600))?;
        Ok(Listener(listener))
    }

    impl Listener {
        pub async fn serve(
            self,
            handler: Arc<dyn Handler>,
            shutdown: watch::Receiver<bool>,
        ) -> io::Result<()> {
            serve_on(self.0, handler, shutdown).await
        }
    }

    async fn serve_on(
        listener: UnixListener,
        handler: Arc<dyn Handler>,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let me = rustix::process::getuid().as_raw();
        loop {
            let (stream, _) = tokio::select! {
                r = listener.accept() => r?,
                _ = shutdown.changed() => return Ok(()),
            };
            match stream.peer_cred() {
                Ok(c) if c.uid() == me => {
                    tokio::spawn(serve_conn(stream, handler.clone()));
                }
                _ => {
                    tracing::warn!(event = "agent.ipc.failed", error.type = "ipc_peer_refused", "IPC connection from another user refused")
                }
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, ServerOptions};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::*;

    /// The current user's SID as a string (`S-1-5-21-…`).
    pub fn user_sid() -> io::Result<String> {
        // SAFETY: the pseudo-handle of this process needs no closing.
        unsafe { process_sid(GetCurrentProcess()) }
    }

    /// The user SID `process` runs as.
    ///
    /// # Safety
    /// `process` must be a valid process handle with query access.
    unsafe fn process_sid(process: HANDLE) -> io::Result<String> {
        // SAFETY: standard token query; every out-pointer is valid, the token
        // handle and the SID string are released before returning.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut c_void,
                len,
                &mut len,
            );
            CloseHandle(token);
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut s: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
                return Err(io::Error::last_os_error());
            }
            let n = (0..).take_while(|&i| *s.add(i) != 0).count();
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
            LocalFree(s as *mut c_void);
            Ok(sid)
        }
    }

    /// Protected DACL: full access for this user only.
    pub fn sddl() -> io::Result<String> {
        Ok(format!("D:P(A;;GA;;;{})", user_sid()?))
    }

    pub fn addr(agent: &str, _dir: &Path) -> io::Result<IpcAddr> {
        Ok(IpcAddr(format!(r"\\.\pipe\idr-{agent}-{}", user_sid()?)))
    }

    pub async fn connect(addr: &IpcAddr) -> io::Result<NamedPipeClient> {
        let client = ClientOptions::new().open(&addr.0)?;
        use std::os::windows::io::AsRawHandle;
        server_is_this_user(client.as_raw_handle() as HANDLE)?;
        Ok(client)
    }

    /// Refuse a pipe whose server runs as someone else (another account could
    /// have created the name first, while the agent wasn't running).
    pub fn server_is_this_user(pipe: HANDLE) -> io::Result<()> {
        use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        let mut pid = 0u32;
        // SAFETY: `pipe` is an open pipe handle; the process handle is closed below.
        let sid = unsafe {
            if GetNamedPipeServerProcessId(pipe, &mut pid) == 0 {
                return Err(io::Error::last_os_error());
            }
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return Err(io::Error::last_os_error());
            }
            let sid = process_sid(process);
            CloseHandle(process);
            sid?
        };
        if sid != user_sid()? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "agent pipe served by another user",
            ));
        }
        Ok(())
    }

    struct Descriptor(PSECURITY_DESCRIPTOR);

    // SAFETY: the descriptor is immutable after creation and owned by this
    // value alone; moving it between threads is fine.
    unsafe impl Send for Descriptor {}

    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.0) };
        }
    }

    fn descriptor() -> io::Result<Descriptor> {
        let wide: Vec<u16> = sddl()?.encode_utf16().chain(Some(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; `sd` receives a LocalAlloc'd descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Descriptor(sd))
    }

    fn create(
        addr: &IpcAddr,
        sd: &Descriptor,
        first: bool,
    ) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        // SAFETY: `sa` and the descriptor it points to outlive the call.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(&addr.0, &mut sa as *mut _ as *mut c_void)
        }
    }

    pub struct Listener {
        addr: IpcAddr,
        sd: Descriptor,
        server: tokio::net::windows::named_pipe::NamedPipeServer,
    }

    pub async fn bind(addr: IpcAddr) -> io::Result<Listener> {
        let sd = descriptor()?;
        // First instance: fails if another process already owns this pipe name.
        let server = create(&addr, &sd, true).map_err(|e| match e.raw_os_error() {
            // ERROR_ACCESS_DENIED / ERROR_PIPE_BUSY: the name is taken.
            Some(5) | Some(231) => in_use(&addr.0),
            _ => e,
        })?;
        Ok(Listener { addr, sd, server })
    }

    impl Listener {
        pub async fn serve(
            self,
            handler: Arc<dyn Handler>,
            mut shutdown: watch::Receiver<bool>,
        ) -> io::Result<()> {
            let Listener {
                addr,
                sd,
                mut server,
            } = self;
            loop {
                tokio::select! {
                    r = server.connect() => r?,
                    _ = shutdown.changed() => return Ok(()),
                }
                let next = create(&addr, &sd, false)?;
                tokio::spawn(serve_conn(
                    std::mem::replace(&mut server, next),
                    handler.clone(),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_claim_per_folder_until_released() {
        let dir = tempfile::tempdir().unwrap();
        let first = claim_dir(dir.path()).unwrap();
        let second = claim_dir(dir.path()).err().expect("folder already claimed");
        assert_eq!(second.kind(), io::ErrorKind::AddrInUse);
        drop(first);
        claim_dir(dir.path()).expect("released on drop");
        let other = tempfile::tempdir().unwrap();
        claim_dir(other.path()).expect("other folders are independent");
    }

    struct Echo;

    #[async_trait]
    impl Handler for Echo {
        async fn handle(&self, req: Request) -> Response {
            Response::ok(serde_json::to_value(req).unwrap())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn request_response_and_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let addr = IpcAddr(format!(
            "{}-{}",
            IpcAddr::for_agent("idr-test", dir.path()).unwrap().0,
            std::process::id()
        ));
        // CLI-020: nobody listening yet.
        assert!(matches!(
            call(&addr, &Request::List).await,
            Err(CallError::Unavailable)
        ));

        let (stop, rx) = watch::channel(false);
        tokio::spawn(serve(addr.clone(), Arc::new(Echo), rx));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let req = Request::Pause { id: "ab".into() };
        for _ in 0..3 {
            let r = call(&addr, &req).await.unwrap();
            assert!(r.ok);
            assert_eq!(r.data["cmd"], "pause");
        }
        let _ = stop.send(true);
    }

    /// ADR-0020: a second agent for the same endpoint can't claim it, and the
    /// first keeps serving; once the first stops, the endpoint is free again.
    #[tokio::test(flavor = "multi_thread")]
    async fn second_bind_is_refused_while_first_serves() {
        let dir = tempfile::tempdir().unwrap();
        let addr = IpcAddr(format!(
            "{}-dup-{}",
            IpcAddr::for_agent("idr-test", dir.path()).unwrap().0,
            std::process::id()
        ));
        let first = bind(addr.clone()).await.unwrap();
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(first.serve(Arc::new(Echo), rx));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let err = bind(addr.clone())
            .await
            .err()
            .expect("duplicate bind refused");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");
        assert!(
            call(&addr, &Request::List).await.unwrap().ok,
            "first still serves"
        );

        let _ = stop.send(true);
        let _ = task.await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        bind(addr).await.expect("free after the first agent stops");
    }

    struct Leasing(std::sync::Mutex<Vec<tokio::sync::mpsc::Sender<serde_json::Value>>>);

    #[async_trait]
    impl Handler for Leasing {
        async fn handle(&self, _: Request) -> Response {
            Response::err("unused")
        }
        async fn attach(
            &self,
        ) -> Option<(Response, tokio::sync::mpsc::Receiver<serde_json::Value>)> {
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            self.0.lock().unwrap().push(tx);
            Some((Response::ok(serde_json::json!({ "leases": 1 })), rx))
        }
    }

    async fn read_json_line<R: AsyncRead + Unpin>(r: &mut BufReader<R>) -> serde_json::Value {
        let mut line = String::new();
        tokio::time::timeout(std::time::Duration::from_secs(3), r.read_line(&mut line))
            .await
            .expect("line in time")
            .unwrap();
        serde_json::from_str(&line).unwrap()
    }

    /// ADR-0020: `agent_attach` replies, then streams pushed events; closing the
    /// client releases the lease (the agent sees its sender closed).
    #[tokio::test(flavor = "multi_thread")]
    async fn attach_streams_events_and_disconnect_releases_lease() {
        let dir = tempfile::tempdir().unwrap();
        let addr = IpcAddr(format!(
            "{}-lease-{}",
            IpcAddr::for_agent("idr-test", dir.path()).unwrap().0,
            std::process::id()
        ));
        let handler = Arc::new(Leasing(Default::default()));
        let (stop, rx) = watch::channel(false);
        tokio::spawn(serve(addr.clone(), handler.clone(), rx));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = imp::connect(&addr).await.unwrap();
        let (r, mut w) = tokio::io::split(client);
        let mut r = BufReader::new(r);
        w.write_all(b"{\"cmd\":\"agent_attach\"}\n").await.unwrap();
        let reply = read_json_line(&mut r).await;
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["data"]["leases"], 1);

        let tx = handler.0.lock().unwrap()[0].clone();
        tx.send(serde_json::json!({ "event": "stopping", "reason": "requested" }))
            .await
            .unwrap();
        assert_eq!(read_json_line(&mut r).await["event"], "stopping");
        assert!(!tx.is_closed(), "lease held while connected");

        drop(w);
        drop(r);
        let released = async {
            while !tx.is_closed() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), released)
            .await
            .expect("lease released when the client disconnects");
        let _ = stop.send(true);
    }

    /// A handler without leases answers `agent_attach` with `unsupported` and
    /// keeps the connection usable.
    #[tokio::test(flavor = "multi_thread")]
    async fn attach_unsupported_keeps_connection() {
        let dir = tempfile::tempdir().unwrap();
        let addr = IpcAddr(format!(
            "{}-nolease-{}",
            IpcAddr::for_agent("idr-test", dir.path()).unwrap().0,
            std::process::id()
        ));
        let (stop, rx) = watch::channel(false);
        tokio::spawn(serve(addr.clone(), Arc::new(Echo), rx));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = imp::connect(&addr).await.unwrap();
        let (r, mut w) = tokio::io::split(client);
        let mut r = BufReader::new(r);
        w.write_all(b"{\"cmd\":\"agent_attach\"}\n{\"cmd\":\"list\"}\n")
            .await
            .unwrap();
        assert_eq!(read_json_line(&mut r).await["error"], "unsupported");
        assert_eq!(read_json_line(&mut r).await["data"]["cmd"], "list");
        let _ = stop.send(true);
    }

    /// The lifecycle requests keep their wire names (`agent_status`, …).
    #[test]
    fn agent_requests_wire_names() {
        let r: Request = serde_json::from_str(r#"{"cmd":"agent_keep","on":true}"#).unwrap();
        assert_eq!(r, Request::AgentKeep { on: true });
        assert_eq!(
            serde_json::to_string(&Request::AgentStatus).unwrap(),
            r#"{"cmd":"agent_status"}"#
        );
        assert_eq!(request_name(&Request::AgentShutdown), "agent_shutdown");
    }

    /// CLI-017: on Windows the pipe's DACL is protected and names only this user.
    #[cfg(windows)]
    #[test]
    fn pipe_dacl_allows_only_this_user() {
        let s = imp::sddl().unwrap();
        assert!(s.starts_with("D:P(A;;GA;;;S-1-"), "{s}");
        assert_eq!(s.matches("(A;").count(), 1, "exactly one allow entry");
    }

    /// CLI-017 / CLI-018: the DACL the OS actually holds for the live pipe grants
    /// this user only (and the pipe rejects remote clients by construction).
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread")]
    async fn live_pipe_dacl_is_owner_only() {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
            SE_KERNEL_OBJECT,
        };
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

        let dir = tempfile::tempdir().unwrap();
        let addr = IpcAddr(format!(
            "{}-dacl-{}",
            IpcAddr::for_agent("idr-test", dir.path()).unwrap().0,
            std::process::id()
        ));
        let (stop, rx) = watch::channel(false);
        tokio::spawn(serve(addr.clone(), Arc::new(Echo), rx));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&addr.0)
            .unwrap();
        // SAFETY: querying our own pipe handle; buffers are LocalFree'd.
        let sddl = unsafe {
            let mut sd = std::ptr::null_mut();
            let rc = GetSecurityInfo(
                client.as_raw_handle() as _,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            );
            assert_eq!(rc, 0, "GetSecurityInfo failed");
            let mut s: *mut u16 = std::ptr::null_mut();
            assert_ne!(
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut s,
                    std::ptr::null_mut()
                ),
                0
            );
            let n = (0..).take_while(|&i| *s.add(i) != 0).count();
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
            LocalFree(s as _);
            LocalFree(sd as _);
            out
        };
        let me = imp::user_sid().unwrap();
        assert!(sddl.starts_with("D:P"), "DACL not protected: {sddl}");
        assert_eq!(sddl.matches("(A;").count(), 1, "{sddl}");
        assert!(sddl.contains(&me), "{sddl}");
        let _ = stop.send(true);
    }

    #[test]
    fn requests_have_stable_json() {
        let r = Request::Accept {
            id: "01".into(),
            out: Some("C:/in".into()),
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"cmd":"accept","id":"01","out":"C:/in"}"#
        );
        assert_eq!(
            serde_json::to_string(&Request::RetryFailed { id: "x".into() }).unwrap(),
            r#"{"cmd":"retry_failed","id":"x"}"#
        );
    }
}

#[derive(Default)]
struct ReqCtx {
    traceparent: String,
    session_id: String,
    operation_id: String,
    transfer_id: String,
}

/// Reads the optional `ctx` object of a request line; the telemetry layer validates every
/// value, so wrong ones are simply ignored.
fn request_ctx(line: &str) -> ReqCtx {
    let v: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
    let s = |k: &str| v["ctx"][k].as_str().unwrap_or_default().to_string();
    ReqCtx {
        traceparent: s("traceparent"),
        session_id: s("session_id"),
        operation_id: s("operation_id"),
        transfer_id: s("transfer_id"),
    }
}

fn request_name(r: &Request) -> &'static str {
    match r {
        Request::Send { .. } => "send",
        Request::List => "list",
        Request::Status { .. } => "status",
        Request::Pause { .. } => "pause",
        Request::Resume { .. } => "resume",
        Request::Cancel { .. } => "cancel",
        Request::RetryFailed { .. } => "retry_failed",
        Request::Accept { .. } => "accept",
        Request::Reject { .. } => "reject",
        Request::Peers => "peers",
        Request::AgentStatus => "agent_status",
        Request::AgentShutdown => "agent_shutdown",
        Request::AgentKeep { .. } => "agent_keep",
        Request::AgentAttach => "agent_attach",
    }
}

#[cfg(test)]
mod ctx_tests {
    use super::*;

    #[test]
    fn ctx_is_optional_and_never_breaks_a_request() {
        let c = request_ctx(
            r#"{"cmd":"list","ctx":{"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}}"#,
        );
        assert!(c.traceparent.starts_with("00-0af765"));
        assert!(request_ctx(r#"{"cmd":"list"}"#).traceparent.is_empty());
        assert!(request_ctx("not json").traceparent.is_empty());
        // The request type ignores the extra field.
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"list","ctx":{}}"#).is_ok());
    }
}
