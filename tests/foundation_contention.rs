//! Exercise the real SQLite timeout and the writes made after Nix returns.
use std::{fs, path::PathBuf, time::Duration};

use serde_json::json;
use sqlx::SqlitePool;
use tiaris_nest::{
    db,
    error::AppResult,
    models::{CacheArtifact, CreateBuildJobRequest},
};

struct Database(PathBuf);

impl Database {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("nest-publication-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    async fn connect(&self) -> SqlitePool {
        db::connect_with_url(&format!(
            "sqlite://{}",
            self.0.join("state.sqlite").display()
        ))
        .await
        .unwrap()
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn running_job(pool: &SqlitePool, revision: &str) -> i64 {
    let job = db::create_build_job(
        pool,
        CreateBuildJobRequest {
            requested_artifact_type: "nixos_closure".into(),
            build_spec: None,
            target: Some("desktop_experience".into()),
            system: Some("x86_64-linux".into()),
            input_revision: revision.into(),
            input_config_hash: "a".repeat(64),
            cache_metadata: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        db::claim_next_build_job(pool).await.unwrap().unwrap().id,
        job.id
    );
    job.id
}

async fn publish_cache(pool: &SqlitePool) -> AppResult<CacheArtifact> {
    db::create_cache_artifact(
        pool,
        serde_json::from_value(json!({
            "artifact_type": "nixos_closure", "hash": "e".repeat(64),
            "size_bytes": 1, "path": "/disposable/cache/closure"
        }))
        .unwrap(),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn foundation_publications_survive_concurrent_file_database_users() {
    let database = Database::new();
    let pool = database.connect().await;
    db::migrate(&pool).await.unwrap();
    let id = running_job(&pool, "concurrent").await;
    let mut tasks = tokio::task::JoinSet::new();
    for lane in 0..8 {
        let pool = pool.clone();
        tasks.spawn(async move {
            for round in 0..100 {
                match lane % 4 {
                    0 => db::update_build_job_logs(
                        &pool,
                        id,
                        &format!("build output {round}\n").repeat(1000),
                    )
                    .await
                    .unwrap(),
                    1 => db::update_build_job_progress(
                        &pool,
                        id,
                        Some(42),
                        "building",
                        "Building closure",
                    )
                    .await
                    .unwrap(),
                    2 => {
                        assert_eq!(
                            db::get_build_job(&pool, id).await.unwrap().status,
                            "running"
                        );
                    }
                    _ => {
                        publish_cache(&pool).await.unwrap();
                    }
                }
                assert_eq!(
                    db::get_build_job(&pool, id).await.unwrap().status,
                    "running"
                );
                tokio::task::yield_now().await;
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    pool.close().await;
}

#[tokio::test]
async fn foundation_progress_survives_a_writer_longer_than_sqlite_busy_timeout() {
    let database = Database::new();
    let pool = database.connect().await;
    db::migrate(&pool).await.unwrap();
    let running = running_job(&pool, "inspecting").await;
    let succeeded = running_job(&pool, "finished").await;
    let cancelled = running_job(&pool, "cancelled").await;

    // The cancellation is invisible until the writer commits. The retried
    // terminal update must see it even though Nix had already succeeded.
    let writer = database.connect().await;
    let mut tx = writer.begin().await.unwrap();
    sqlx::query("UPDATE nest_build_jobs SET cancel_requested_at = CURRENT_TIMESTAMP WHERE id = ?")
        .bind(cancelled)
        .execute(&mut *tx)
        .await
        .unwrap();
    let finish = |id| {
        db::finish_build_job(
            &pool,
            id,
            "succeeded",
            "completed",
            "",
            "/nix/store/output",
            "",
            1,
            Some(0),
            None,
        )
    };
    let (progress, logs, result, cancelled_result, cached, released) = tokio::join!(
        db::update_build_job_progress(
            &pool,
            running,
            Some(80),
            "inspecting",
            "Inspecting build output"
        ),
        db::update_build_job_logs(&pool, running, "retained completed-build output"),
        finish(succeeded),
        finish(cancelled),
        publish_cache(&pool),
        async {
            // Cross the five-second timeout on every connection.
            tokio::time::sleep(Duration::from_secs(6)).await;
            tx.commit().await
        }
    );
    released.unwrap();
    progress.unwrap();
    logs.unwrap();
    assert_eq!(result.unwrap().status, "succeeded");
    assert_eq!(cancelled_result.unwrap().status, "cancelled");
    let artifact = cached.unwrap();
    writer.close().await;
    pool.close().await;

    let reopened = database.connect().await;
    let state = db::get_build_job(&reopened, running).await.unwrap();
    assert_eq!(state.progress_percent, Some(80));
    assert_eq!(state.logs, "retained completed-build output");
    let done = db::get_build_job(&reopened, succeeded).await.unwrap();
    assert_eq!(done.status, "succeeded");
    assert_eq!(done.logs, "completed");
    assert_eq!(done.output_path, "/nix/store/output");
    let stopped = db::get_build_job(&reopened, cancelled).await.unwrap();
    assert_eq!(stopped.status, "cancelled");
    assert!(stopped.output_path.is_empty());
    let saved = db::list_cache_artifacts(&reopened).await.unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].id, artifact.id);
    assert_eq!(saved[0].hash, "e".repeat(64));
    reopened.close().await;
}
