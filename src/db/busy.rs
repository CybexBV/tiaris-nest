//! Retry one idempotent SQLite write after the connection's own busy timeout.
//! The caller keeps ownership of the build output throughout the wait.
use std::{future::Future, time::Duration};

use tokio::time::{Instant, sleep};

const RETRY_DELAY: Duration = Duration::from_millis(100);
pub(super) const BRIEF: Limit = Limit::Attempts(8);
// A writer held the lock for 55 seconds during qualification. A completed
// build and its cache row must outlast the shorter progress retry window.
pub(super) const OUTCOME: Limit = Limit::Elapsed(Duration::from_secs(5 * 60));

pub(super) enum Limit {
    Attempts(u32),
    Elapsed(Duration),
}

pub(super) async fn publish<T, F>(
    operation: &'static str,
    limit: Limit,
    mut write: impl FnMut() -> F,
) -> Result<T, sqlx::Error>
where
    F: Future<Output = Result<T, sqlx::Error>>,
{
    let start = Instant::now();
    let mut attempt = 0;
    loop {
        attempt += 1;
        let error = match write().await {
            Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("5") => error,
            result => return result,
        };
        let elapsed = start.elapsed();
        let exhausted = match limit {
            Limit::Attempts(max) => attempt >= max,
            Limit::Elapsed(budget) => elapsed + RETRY_DELAY >= budget,
        };
        if exhausted {
            return Err(sqlx::Error::Database(error));
        }
        tracing::warn!(
            operation,
            attempt,
            elapsed_seconds = elapsed.as_secs(),
            "SQLite writer busy, retrying publication"
        );
        sleep(RETRY_DELAY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    #[tokio::test]
    async fn busy_limits_preserve_the_database_error_and_only_the_outcome_keeps_trying() {
        let path = std::env::temp_dir().join(format!("nest-busy-{}.sqlite", uuid::Uuid::new_v4()));
        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true)
            .busy_timeout(Duration::from_millis(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE probe(value INTEGER)")
            .execute(&pool)
            .await
            .unwrap();
        let mut writer = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO probe VALUES (1)")
            .execute(&mut *writer)
            .await
            .unwrap();

        let insert = || sqlx::query("INSERT INTO probe VALUES (2)").execute(&pool);
        let mut attempts = 0;
        let error = publish("brief", BRIEF, || {
            attempts += 1;
            insert()
        })
        .await
        .unwrap_err();
        assert_eq!(attempts, 8);
        assert!(matches!(error, sqlx::Error::Database(e) if e.code().as_deref() == Some("5")));

        let error = publish(
            "deadline",
            Limit::Elapsed(Duration::from_millis(200)),
            insert,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, sqlx::Error::Database(e) if e.code().as_deref() == Some("5")));

        // Release only once the final write has outlasted the progress limit.
        let release = tokio::sync::Notify::new();
        let mut attempts = 0;
        let (published, committed) = tokio::join!(
            publish("outcome", OUTCOME, || {
                attempts += 1;
                if attempts == 9 {
                    release.notify_one();
                }
                insert()
            }),
            async {
                tokio::time::timeout(Duration::from_secs(10), release.notified())
                    .await
                    .unwrap();
                writer.commit().await
            }
        );
        committed.unwrap();
        published.unwrap();
        let values: Vec<i64> = sqlx::query_scalar("SELECT value FROM probe ORDER BY value")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(values, [1, 2]);
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn non_busy_sqlite_errors_return_immediately() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let mut attempts = 0;
        let error = publish("invalid", BRIEF, || {
            attempts += 1;
            sqlx::query("INSERT INTO absent VALUES (1)").execute(&pool)
        })
        .await
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert!(matches!(error, sqlx::Error::Database(e) if e.code().as_deref() == Some("1")));
    }
}
