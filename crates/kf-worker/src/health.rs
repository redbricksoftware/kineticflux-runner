use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::logging::WorkerLogger;

/// Tiny liveness/readiness HTTP surface for the worker (RES-RUN-11).
///
/// - `/healthz` answers 200 as long as the runtime is turning.
/// - `/readyz` answers 200 only when the worker can actually take work; goes 503
///   during boot and the moment a drain starts.
///
/// Off by default when `WORKER_HEALTH_PORT` is unset.
pub struct HealthServer {
    pub port: u16,
    pub addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl HealthServer {
    pub async fn start(
        host: &str,
        port: u16,
        is_ready: Arc<dyn Fn() -> bool + Send + Sync>,
        log: WorkerLogger,
    ) -> std::io::Result<Self> {
        let bind_addr = format!("{host}:{port}");
        let listener = TcpListener::bind(&bind_addr).await?;
        let addr = listener.local_addr()?;
        let bound_port = addr.port();
        log.info("health_server_listening", json!({ "port": bound_port }));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let log_clone = log.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        let Ok((stream, _peer)) = accept_res else {
                            continue;
                        };
                        let ready_fn = Arc::clone(&is_ready);
                        let mut conn_rx = shutdown_rx.clone();
                        let conn_log = log_clone.clone();
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let ready_fn = Arc::clone(&ready_fn);
                                async move { Ok::<_, Infallible>(handle_request(req, &*ready_fn)) }
                            });
                            let conn = http1::Builder::new()
                                .timer(hyper_util::rt::TokioTimer::new())
                                .keep_alive(true)
                                .header_read_timeout(std::time::Duration::from_secs(5))
                                .serve_connection(io, svc);
                            tokio::pin!(conn);
                            tokio::select! {
                                res = &mut conn => {
                                    if let Err(err) = res {
                                        conn_log.warn("health_server_error", json!({ "err": err.to_string() }));
                                    }
                                }
                                _ = conn_rx.changed() => {
                                    // Abort keep-alive sockets promptly so graceful shutdown never stalls.
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            port: bound_port,
            addr,
            shutdown_tx,
            task: Some(task),
        })
    }

    pub async fn close(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
        }
    }
}

fn handle_request(
    req: Request<Incoming>,
    is_ready: &(dyn Fn() -> bool + Send + Sync),
) -> Response<Full<Bytes>> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(ALLOW, "GET, HEAD")
            .header(CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::new()))
            .expect("static response");
    }
    let path = req.uri().path();
    let head_only = req.method() == Method::HEAD;
    match path {
        "/healthz" => json_response(StatusCode::OK, r#"{"status":"ok"}"#, head_only),
        "/readyz" => {
            if is_ready() {
                json_response(StatusCode::OK, r#"{"status":"ready"}"#, head_only)
            } else {
                json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"status":"not_ready"}"#,
                    head_only,
                )
            }
        }
        _ => json_response(
            StatusCode::NOT_FOUND,
            r#"{"status":"not_found"}"#,
            head_only,
        ),
    }
}

fn json_response(status: StatusCode, body: &'static str, head_only: bool) -> Response<Full<Bytes>> {
    let bytes = if head_only {
        Bytes::new()
    } else {
        Bytes::from_static(body.as_bytes())
    };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, body.len().to_string())
        // Never let a proxy or the probe itself serve a stale readiness answer.
        .header(CACHE_CONTROL, "no-store")
        .body(Full::new(bytes))
        .expect("static response")
}
