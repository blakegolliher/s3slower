//! The S3 workload of s3slower's runtime tests, with the AWS SDK for Rust
//! and its default TLS (rustls). It makes the twelve requests listed in
//! ../README.md and prints each as a line of JSON, for the test to hold
//! against what the tracer reported.

use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;

use aws_sdk_s3::config::interceptors::BeforeDeserializationInterceptorContextRef;
use aws_sdk_s3::config::retry::RetryConfig;
use aws_sdk_s3::config::{ConfigBag, Intercept, Region, RuntimeComponents};
use aws_sdk_s3::error::BoxError;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use aws_sdk_s3::Client;

/// Remembers the HTTP status of the last response: the SDK's outputs do not
/// carry it.
#[derive(Debug, Clone, Default)]
struct LastStatus(Arc<AtomicU16>);

impl Intercept for LastStatus {
    fn name(&self) -> &'static str {
        "LastStatus"
    }

    fn read_before_deserialization(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _components: &RuntimeComponents,
        _config: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        self.0.store(context.response().status().as_u16(), Ordering::SeqCst);
        Ok(())
    }
}

struct Run {
    status: LastStatus,
    failed: AtomicU32,
}

impl Run {
    /// Reports one request with the status its response came with, 0 if
    /// none came.
    fn report<T, E: std::fmt::Debug>(&self, op: &str, want: u16, result: Result<T, E>) -> Option<T> {
        let status = self.status.0.swap(0, Ordering::SeqCst);
        if status == 0 {
            if let Err(e) = &result {
                eprintln!("{op}: {e:?}");
            }
        }
        if status != want {
            self.failed.fetch_add(1, Ordering::SeqCst);
        }
        println!("{{\"op\":\"{op}\",\"status\":{status}}}");
        result.ok()
    }
}

#[tokio::main]
async fn main() {
    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(bucket), Some(prefix)) = (env("S3_BUCKET"), env("S3_PREFIX")) else {
        eprintln!("S3_BUCKET and S3_PREFIX are required");
        std::process::exit(2);
    };
    let endpoint = env("S3_ENDPOINT");
    let path_style = env("S3_PATH_STYLE").map(|v| v == "1").unwrap_or(endpoint.is_some());
    let region = env("AWS_REGION").unwrap_or_else(|| "us-east-1".to_string());

    let run = Run { status: LastStatus::default(), failed: AtomicU32::new(0) };
    let shared = aws_config::from_env().region(Region::new(region)).load().await;
    let mut config = aws_sdk_s3::config::Builder::from(&shared)
        .force_path_style(path_style)
        .retry_config(RetryConfig::disabled())
        .interceptor(run.status.clone());
    if let Some(endpoint) = endpoint {
        config = config.endpoint_url(endpoint);
    }
    let s3 = Client::from_conf(config.build());

    println!(
        "{{\"client\":\"rust\",\"pid\":{},\"runtime\":\"aws-sdk-rust\",\"tls\":\"rustls\"}}",
        std::process::id()
    );

    let dir = format!("{prefix}/rust");
    let key = format!("{dir}/object");
    let big = format!("{dir}/multipart");
    let small = vec![b'r'; 4096];
    let part1 = vec![b'1'; 5 * 1024 * 1024];
    let part2 = vec![b'2'; 1024];

    run.report("PUT_OBJECT", 200, s3.put_object().bucket(&bucket).key(&key).body(ByteStream::from(small)).send().await);
    if let Some(got) = run.report("GET_OBJECT", 200, s3.get_object().bucket(&bucket).key(&key).send().await) {
        let _ = got.body.collect().await;
    }
    run.report("HEAD_OBJECT", 200, s3.head_object().bucket(&bucket).key(&key).send().await);
    run.report("LIST_PREFIX", 200, s3.list_objects_v2().bucket(&bucket).prefix(format!("{dir}/")).send().await);
    if let Some(got) = run.report(
        "GET_OBJECT_RANGE",
        206,
        s3.get_object().bucket(&bucket).key(&key).range("bytes=0-99").send().await,
    ) {
        let _ = got.body.collect().await;
    }
    let created = run.report("MPU_CREATE", 200, s3.create_multipart_upload().bucket(&bucket).key(&big).send().await);
    let upload_id = created.and_then(|c| c.upload_id).unwrap_or_default();
    let mut parts = Vec::new();
    for (number, body) in [(1, part1), (2, part2)] {
        let sent = s3
            .upload_part()
            .bucket(&bucket)
            .key(&big)
            .upload_id(&upload_id)
            .part_number(number)
            .body(ByteStream::from(body))
            .send()
            .await;
        let etag = run.report("MPU_PART", 200, sent).and_then(|p| p.e_tag);
        parts.push(CompletedPart::builder().part_number(number).set_e_tag(etag).build());
    }
    run.report(
        "MPU_COMPLETE",
        200,
        s3.complete_multipart_upload()
            .bucket(&bucket)
            .key(&big)
            .upload_id(&upload_id)
            .multipart_upload(CompletedMultipartUpload::builder().set_parts(Some(parts)).build())
            .send()
            .await,
    );
    run.report("HEAD_OBJECT", 404, s3.head_object().bucket(&bucket).key(format!("{dir}/missing")).send().await);
    run.report("DELETE_OBJECT", 204, s3.delete_object().bucket(&bucket).key(&key).send().await);
    run.report("DELETE_OBJECT", 204, s3.delete_object().bucket(&bucket).key(&big).send().await);

    std::process::exit(if run.failed.load(Ordering::SeqCst) == 0 { 0 } else { 1 });
}
