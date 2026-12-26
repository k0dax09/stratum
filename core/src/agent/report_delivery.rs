//! In-memory delivery of the completed task receipt. A lost HTTP reply is
//! not permission to execute the task again. The server remains authoritative
//! about lease expiry and the exact idempotent receipt.
use crate::contract::Report;
use reqwest::{blocking::Client, StatusCode, Url};
use std::error::Error;

struct PendingReport {
    task_id: i64,
    report: Report,
}

#[derive(Default)]
pub(super) struct ReportDelivery {
    pending: Option<PendingReport>,
}

fn retryable_status(status: StatusCode) -> bool {
    status.is_server_error()
        || matches!(
            status,
            StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
        )
}

impl ReportDelivery {
    pub(super) fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn record(&mut self, task_id: i64, report: Report) {
        debug_assert!(
            self.pending.is_none(),
            "pending receipt must be delivered first"
        );
        self.pending = Some(PendingReport { task_id, report });
    }

    pub(super) fn flush(
        &mut self,
        client: &Client,
        base: &Url,
        token: &str,
    ) -> Result<(), Box<dyn Error>> {
        let Some(pending) = self.pending.as_ref() else {
            return Ok(());
        };
        // On a transport error the server might already have committed.
        // Keep the same report and retry through the normal poll backoff.
        let response = client
            .post(base.join(&format!("v1/agent/tasks/{}/report", pending.task_id))?)
            .bearer_auth(token)
            .json(&pending.report)
            .send()?;
        let status = response.status();
        if status == StatusCode::NO_CONTENT {
            println!(
                "task {} {}, attempt {}",
                pending.task_id,
                pending.report.outcome.as_str(),
                pending.report.attempt
            );
            self.pending = None;
            return Ok(());
        }
        // Keep only transient replies. In particular, a stale lease (409)
        // is authoritative, not a reason to keep retrying forever. A 401
        // remains a reqwest status error so the main loop exits as before.
        if !retryable_status(status) {
            self.pending = None;
        }
        response.error_for_status()?;
        Err(format!("unexpected report status: {status}").into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_delivery_retries_only_transient_http_statuses() {
        for status in [408, 429, 500, 502, 503, 504] {
            assert!(retryable_status(StatusCode::from_u16(status).unwrap()));
        }
        for status in [200, 204, 301, 400, 401, 403, 404, 409, 413, 422] {
            assert!(!retryable_status(StatusCode::from_u16(status).unwrap()));
        }
    }
}
