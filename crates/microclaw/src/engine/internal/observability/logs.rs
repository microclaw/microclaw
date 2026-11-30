use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use opentelemetry_otlp::{Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::logs::log_processor_with_async_runtime::BatchLogProcessor;
use opentelemetry_sdk::logs::{BatchConfigBuilder, SdkLoggerProvider};
use opentelemetry_sdk::runtime;
use serde_yaml::Value;
use tracing::{debug, info, warn};

use crate::engine::internal::observability::sdk::{
    get_bool, get_trimmed, parse_headers, OTelSdkContext,
};

#[derive(Clone)]
pub struct OtlpLogExporter {
    provider: Arc<SdkLoggerProvider>,
}

impl OtlpLogExporter {
    pub fn from_observability(observability: Option<&Value>) -> Option<Arc<Self>> {
        let map = observability?.as_mapping()?;
        let enabled = get_bool(map, "otlp_logs_enabled").unwrap_or(false);
        if !enabled {
            debug!("otlp log exporter disabled by config");
            return None;
        }
        let endpoint = get_trimmed(map, "otlp_logs_endpoint")?.to_string();
        let sdk = OTelSdkContext::from_observability(map);
        let headers = parse_headers(map);

        let mut exporter_builder = opentelemetry_otlp::LogExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_http_client(reqwest::Client::new())
            .with_endpoint(endpoint.clone());
        if !headers.is_empty() {
            exporter_builder =
                exporter_builder.with_headers(headers.into_iter().collect::<HashMap<_, _>>());
        }
        let exporter = match exporter_builder.build() {
            Ok(exporter) => exporter,
            Err(err) => {
                warn!(
                    endpoint = %endpoint,
                    "failed to build otlp log exporter: {}",
                    err
                );
                return None;
            }
        };
        let batch_config = BatchConfigBuilder::default()
            .with_max_queue_size(8192)
            .with_max_export_batch_size(512)
            .with_scheduled_delay(Duration::from_millis(1000))
            .build();
        let processor = BatchLogProcessor::builder(exporter, runtime::Tokio)
            .with_batch_config(batch_config)
            .build();
        let provider = SdkLoggerProvider::builder()
            .with_resource(sdk.resource)
            .with_log_processor(processor)
            .build();
        info!(
            endpoint = %endpoint,
            service_name = %sdk.service_name,
            "otlp log exporter initialized"
        );

        Some(Arc::new(Self {
            provider: Arc::new(provider),
        }))
    }

    pub fn logger_provider(&self) -> Arc<SdkLoggerProvider> {
        self.provider.clone()
    }
}

impl Drop for OtlpLogExporter {
    fn drop(&mut self) {
        if let Err(err) = self.provider.force_flush() {
            warn!("otlp log exporter force_flush failed: {}", err);
        } else {
            debug!("otlp log exporter force_flush succeeded");
        }
    }
}
