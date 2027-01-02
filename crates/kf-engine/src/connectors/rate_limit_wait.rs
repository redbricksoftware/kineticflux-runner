//! Wait out a vendor's rate limit and retry the call (max 3 waits, max 60s wait).
//! Direct port of `runner/src/connectors/_rateLimitWait.ts`.

use std::future::Future;
use std::time::Duration;
use tokio::sync::watch;

use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::ConnectorContext;
use crate::http_guard::HttpGuardError;

pub const MAX_WAITS: usize = 3;
pub const MAX_RETRY_AFTER_WAIT_MS: u64 = 60_000;

/// Uniform `[0.0, 1.0)` jitter factor for SDK retry backoff formulas.
/// Uses `ctx.http_opts.test_retry_jitter_override` in deterministic tests, else OS randomness.
pub fn retry_jitter_unit(ctx: &ConnectorContext<'_>) -> f64 {
    if let Some(ov) = ctx.http_opts.test_retry_jitter_override {
        return ov.clamp(0.0, 1.0);
    }
    random_unit()
}

/// From 0 up to 1, without 1.
pub fn random_unit() -> f64 {
    let rand_bits = (uuid::Uuid::new_v4().as_u128() >> 75) as u64;
    (rand_bits as f64) / ((1u64 << 53) as f64)
}

/// Sleep between retry attempts, aborting immediately if `ctx.cancel_rx` fires.
/// Honors `ctx.instant_rate_limit_sleep` (skip sleep, yield & check cancel) and
/// `ctx.http_opts.retry_delay_divisor` (scale real waits down in timing tests).
pub async fn sleep_retry_cancellable(
    ctx: &ConnectorContext<'_>,
    delay_ms: u64,
) -> Result<(), HttpGuardError> {
    if ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err(HttpGuardError::Cancelled);
    }
    if delay_ms == 0 {
        return Ok(());
    }
    if ctx.instant_rate_limit_sleep {
        tokio::task::yield_now().await;
        if ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(HttpGuardError::Cancelled);
        }
        return Ok(());
    }
    let actual_ms = match ctx.http_opts.retry_delay_divisor {
        Some(d) if d > 1 => (delay_ms / d).max(1),
        _ => delay_ms,
    };
    if sleep_unless_cancelled(Duration::from_millis(actual_ms), ctx.cancel_rx.as_ref()).await {
        Ok(())
    } else {
        Err(HttpGuardError::Cancelled)
    }
}

/// How long `waitOutRateLimits` waits after try `waits + 1`. None: too long to wait here.
pub fn rate_limit_delay(waits: usize, base_delay_ms: u64, retry_after_ms: Option<u64>) -> Option<u64> {
    let delay = retry_after_ms.unwrap_or(0).max(base_delay_ms.saturating_mul(1u64 << waits));
    (delay <= MAX_RETRY_AFTER_WAIT_MS).then_some(delay)
}

/// The connection failed or nothing came in time, so there is no answer.
pub fn is_without_answer(err: &HttpGuardError) -> bool {
    matches!(err, HttpGuardError::PreResponseTransport(_) | HttpGuardError::PostSendTransport(_) | HttpGuardError::Timeout(_))
}

/// A wait that ends at once when the run is stopped. The answer is false then.
pub async fn sleep_unless_cancelled(wait: Duration, cancel_rx: Option<&watch::Receiver<bool>>) -> bool {
    let Some(rx) = cancel_rx else {
        tokio::time::sleep(wait).await;
        return true;
    };
    let mut rx = rx.clone();
    let stopped = async {
        if rx.wait_for(|stop| *stop).await.is_err() {
            // Nobody is left who could stop it.
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        biased;
        () = stopped => false,
        () = tokio::time::sleep(wait) => true,
    }
}

/// Retry `fn` on `CONNECTOR_RATE_LIMITED` (and optionally `CONNECTOR_NETWORK_ERROR` for reads).
/// Never retries ambiguous writes. Hands waits > `MAX_RETRY_AFTER_WAIT_MS` back to the caller.
pub async fn wait_out_rate_limits<T, F, Fut>(
    f: F,
    base_delay_ms: u64,
    also_network_errors: bool,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<T, ConnectorError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, ConnectorError>>,
{
    wait_out_rate_limits_inner(f, base_delay_ms, also_network_errors, cancel_rx, false).await
}

/// Same as [`wait_out_rate_limits`], optionally skipping sleep (for deterministic test replays).
pub async fn wait_out_rate_limits_inner<T, F, Fut>(
    mut f: F,
    base_delay_ms: u64,
    also_network_errors: bool,
    cancel_rx: Option<watch::Receiver<bool>>,
    instant_sleep: bool,
) -> Result<T, ConnectorError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, ConnectorError>>,
{
    for waits in 0.. {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(ConnectorError::plain(
                "CONNECTOR_CANCELLED",
                "connector",
                "Request cancelled",
            ));
        }
        match f().await {
            Ok(v) => return Ok(v),
            Err(err) => {
                let again = err.code == "CONNECTOR_RATE_LIMITED"
                    || (also_network_errors && err.code == "CONNECTOR_NETWORK_ERROR");
                if !again || waits >= MAX_WAITS {
                    return Err(err);
                }
                let Some(delay) = rate_limit_delay(waits, base_delay_ms, err.retry_after_ms) else {
                    return Err(err);
                };
                let dur = Duration::from_millis(delay);
                if instant_sleep {
                    tokio::task::yield_now().await;
                } else if !sleep_unless_cancelled(dur, cancel_rx.as_ref()).await {
                    return Err(ConnectorError::plain("CONNECTOR_CANCELLED", &err.vendor, "Request cancelled"));
                }
            }
        }
    }
    unreachable!()
}
