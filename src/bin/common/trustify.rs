use crate::common::trustify_requests::{
    AdvisoryListRequest, AdvisoryUriRequest, PurlVulnerabilitiesRequest, SbomListPackagesRequest,
    SbomListRequest, SbomUriRequest, UrlEncodeRequest, VulnerabilitiesForMultiplePurlsRequest,
    VulnerabilitiesListRequest, VulnerabilityDetailsRequest,
};
use reqwest::blocking::{Client, RequestBuilder, Response};
use rmcp::{
    ErrorData, ServerHandler,
    handler::server::wrapper::Parameters,
    model::{
        CallToolResult, ContentBlock, Implementation, ProtocolVersion, ServerCapabilities,
        ServerConfig,
    },
    tool, tool_handler, tool_router,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashMap, env, ops::Deref, sync::Arc};
use tokio::sync::{OnceCell, RwLock};
use tracing::{info, warn};

const MIN_TRUSTIFY_VERSION: &str = "0.7.3";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustifyInfo {
    version: String,
}

#[derive(Clone)]
struct TokenProvider {
    client: Arc<openid::Client>,
    current_token: Arc<RwLock<Option<openid::TemporalBearerGuard>>>,
}

impl TokenProvider {
    async fn create(issuer_url: &str, client_id: &str, client_secret: &str) -> Self {
        let client = openid::Client::discover(
            client_id.to_string(),
            Some(client_secret.to_string()),
            None,
            issuer_url.parse().unwrap(),
        )
        .await
        .unwrap();

        Self {
            client: Arc::new(client),
            current_token: Arc::new(RwLock::new(None)),
        }
    }

    fn is_token_valid(token: &openid::TemporalBearerGuard) -> bool {
        match token.expires_at() {
            Some(expires_at) => {
                let margin = chrono::Duration::seconds(30);
                chrono::Utc::now() + margin < expires_at
            }
            None => !token.expired(),
        }
    }

    async fn get_access_token(&self) -> String {
        if let Some(token) = self.current_token.read().await.deref() {
            if Self::is_token_valid(token) {
                return token.as_ref().access_token.clone();
            }
        }

        let mut lock = self.current_token.write().await;
        if let Some(token) = lock.deref() {
            if Self::is_token_valid(token) {
                return token.as_ref().access_token.clone();
            }
        }

        let new_token: openid::TemporalBearerGuard = self
            .client
            .request_token_using_client_credentials(None)
            .await
            .unwrap()
            .into();

        let access_token = new_token.as_ref().access_token.clone();
        lock.replace(new_token);
        access_token
    }
}

#[derive(Clone)]
pub struct Trustify {
    http_client: Client,
    api_base_url: String,
    openid_issuer_url: String,
    token_provider: OnceCell<TokenProvider>,
    open_client_id: String,
    open_client_secret: String,
}

#[tool_router]
impl Trustify {
    pub fn new() -> Self {
        let api_base_url = env::var("API_URL").expect("Missing the API_URL environment variable.");
        let openid_issuer_url = env::var("OPENID_ISSUER_URL")
            .expect("Missing the OPENID_ISSUER_URL environment variable.");
        let open_client_id = env::var("OPENID_CLIENT_ID")
            .expect("Missing the OPENID_CLIENT_ID environment variable.");
        let open_client_secret = env::var("OPENID_CLIENT_SECRET")
            .expect("Missing the OPENID_CLIENT_SECRET environment variable.");

        // Initialize HTTP client
        let http_client = Client::builder()
            .user_agent("trustify-tools-server")
            .build()
            .expect("Failed to create HTTP client");

        let trustify = Self {
            http_client,
            api_base_url,
            openid_issuer_url,
            token_provider: OnceCell::default(),
            open_client_id,
            open_client_secret,
        };

        trustify.check_api_version();
        trustify
    }

    fn check_api_version(&self) {
        let url = format!("{}/.well-known/trustify", self.api_base_url);
        match self.http_client.get(&url).send() {
            Ok(response) if response.status().is_success() => {
                match response.json::<TrustifyInfo>() {
                    Ok(info) => {
                        let version = info.version.trim_start_matches('v');
                        if Self::version_lt(version, MIN_TRUSTIFY_VERSION) {
                            panic!(
                                "Trustify instance version {} is below the minimum required {}. \
                                 This MCP server uses /api/v3/ endpoints which require Trustify >= {}.",
                                version, MIN_TRUSTIFY_VERSION, MIN_TRUSTIFY_VERSION
                            );
                        }
                        info!("Connected to Trustify instance version {}", version);
                    }
                    Err(e) => {
                        warn!(
                            "Could not parse Trustify version info: {e}. Proceeding without version check."
                        );
                    }
                }
            }
            Ok(response) => {
                warn!(
                    "Trustify well-known endpoint returned status {}. Proceeding without version check.",
                    response.status()
                );
            }
            Err(e) => {
                warn!("Could not reach Trustify at {url}: {e}. Proceeding without version check.");
            }
        }
    }

    fn version_lt(version: &str, minimum: &str) -> bool {
        let parse = |s: &str| -> (u32, u32, u32) {
            let mut parts = s.splitn(3, '.');
            let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
            let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
            let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
            (major, minor, patch)
        };
        parse(version) < parse(minimum)
    }

    async fn get_bearer(&self) -> String {
        self.token_provider
            .get_or_init(|| {
                TokenProvider::create(
                    &self.openid_issuer_url,
                    &self.open_client_id,
                    &self.open_client_secret,
                )
            })
            .await
            .get_access_token()
            .await
    }

    #[tool(description = "Call the info endpoint for a trustify instance")]
    async fn trustify_info(&self) -> Result<CallToolResult, ErrorData> {
        // Trustify /.well-known/trustify URL
        let url = format!("{}/.well-known/trustify", self.api_base_url);
        self.get(url).await
    }

    #[tool(description = "Get a list of sboms from a trustify instance")]
    async fn trustify_sboms_list(
        &self,
        Parameters(params): Parameters<SbomListRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let url = format!(
            "{}/api/v3/sbom?q={}&limit={}",
            self.api_base_url,
            urlencoding::encode(&params.query),
            params.limit
        );
        self.get(url).await
    }

    #[tool(description = "Get the details of a SBOM from a trustify instance by SBOM URI")]
    async fn trustify_sbom_details(
        &self,
        Parameters(params): Parameters<SbomUriRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let url = format!(
            "{}/api/v3/sbom/{}",
            self.api_base_url,
            urlencoding::encode(&params.sbom_uri)
        );
        self.get(url).await
    }

    #[tool(description = "Get a list of packages contained in an sboms from a trustify instance")]
    async fn trustify_sbom_list_packages(
        &self,
        Parameters(params): Parameters<SbomListPackagesRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let url = format!(
            "{}/api/v3/sbom/{}/packages?q={}&limit={}",
            self.api_base_url,
            urlencoding::encode(&params.sbom_uri),
            urlencoding::encode(&params.query),
            params.limit
        );
        self.get(url).await
    }

    #[tool(
        description = "Provide the SBOM ID URN UUID to get a list of all the advisories with vulnerabilities related to an SBOM from a trustify instance"
    )]
    async fn trustify_sbom_list_advisories(
        &self,
        Parameters(param): Parameters<SbomUriRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let url = format!(
            "{}/api/v3/sbom/{}/advisory",
            self.api_base_url,
            urlencoding::encode(&param.sbom_uri)
        );
        self.get(url).await
    }

    #[tool(
        description = "Provide a package url-encoded PURL to get the list of vulnerabilities affecting if from a trustify instance"
    )]
    async fn trustify_purl_vulnerabilities(
        &self,
        Parameters(param): Parameters<PurlVulnerabilitiesRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let url = format!(
            "{}/api/v3/purl/{}",
            self.api_base_url, param.package_uri_or_purl
        );
        self.get(url).await
    }

    #[tool(
        description = "Get a list of vulnerabilities from a trustify instance filtering them by severity and publication date and sorted by publish date"
    )]
    async fn trustify_vulnerabilities_list(
        &self,
        Parameters(params): Parameters<VulnerabilitiesListRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let url = format!(
            "{}/api/v3/vulnerability?limit={}&offset=0&q={}%26published>{}%26published<{}&sort={}:{}",
            self.api_base_url,
            params.limit,
            params.query,
            params.published_after,
            params.published_before,
            params.sort_field,
            params.sort_direction
        );
        self.get(url).await
    }

    #[tool(
        description = "Get a list of vulnerabilities from a trustify instance affecting the array of PURLs provided in input"
    )]
    async fn trustify_vulnerabilities_for_multiple_purls(
        &self,
        Parameters(param): Parameters<VulnerabilitiesForMultiplePurlsRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let mut purl_data = HashMap::new();
        purl_data.insert("purls", param.purls);

        let response = self
            .post_raw(
                format!("{}/api/v3/vulnerability/analyze", self.api_base_url),
                &purl_data,
            )
            .await?;

        let mut response_json: Value = match response.json() {
            Ok(json) => json,
            Err(error) => {
                return Err(ErrorData::internal_error(
                    format!("Trustify API returned error: {:?}", error),
                    None,
                ));
            }
        };

        // Slim the response by removing verbose fields.
        // API v3 structure: { "purl": { "details": [ { vuln fields..., "purl_statuses": [ { "advisory": {...}, "scores": [...] } ] } ] } }
        if let Value::Object(purls) = &mut response_json {
            for (_purl, purl_data) in purls.iter_mut() {
                if let Some(Value::Array(details)) = purl_data.get_mut("details") {
                    for vuln in details.iter_mut() {
                        if let Value::Object(v) = vuln {
                            v.remove("description");
                            v.remove("reserved");
                            v.remove("modified");
                            if let Some(Value::Array(statuses)) = v.get_mut("purl_statuses") {
                                for status in statuses.iter_mut() {
                                    if let Value::Object(s) = status {
                                        if let Some(Value::Object(adv)) = s.get_mut("advisory") {
                                            adv.remove("document_id");
                                            adv.remove("issuer");
                                            adv.remove("published");
                                            adv.remove("modified");
                                            adv.remove("title");
                                        }
                                        s.remove("scores");
                                        if let Some(Value::Object(nested_vuln)) =
                                            s.get_mut("vulnerability")
                                        {
                                            nested_vuln.remove("description");
                                            nested_vuln.remove("reserved");
                                            nested_vuln.remove("modified");
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(CallToolResult::success(vec![ContentBlock::json(
            response_json,
        )?]))
    }

    #[tool(description = "Get the details of a vulnerability from a trustify instance by CVE ID")]
    async fn trustify_vulnerability_details(
        &self,
        Parameters(param): Parameters<VulnerabilityDetailsRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        self.get(format!(
            "{}/api/v3/vulnerability/{}",
            self.api_base_url, param.cve_id
        ))
        .await
    }

    #[tool(
        description = "Get a list of advisories from a trustify instance filtering them by severity and publication date and sorted by publish date"
    )]
    async fn trustify_advisories_list(
        &self,
        Parameters(params): Parameters<AdvisoryListRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let url = format!(
            "{}/api/v3/advisory?limit={}&offset=0&q={}&sort={}",
            self.api_base_url, params.limit, params.query, params.sort
        );
        self.get(url).await
    }

    #[tool(description = "Get the details of a advisory from a trustify instance by advisory URI")]
    async fn trustify_advisory_details(
        &self,
        Parameters(params): Parameters<AdvisoryUriRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let url = format!(
            "{}/api/v3/advisory/{}",
            self.api_base_url,
            urlencoding::encode(&params.advisory_uri)
        );
        self.get(url).await
    }

    #[tool(description = "URL encode a string")]
    fn url_encode(
        &self,
        Parameters(param): Parameters<UrlEncodeRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(CallToolResult::success(vec![ContentBlock::text(
            urlencoding::encode(param.input.as_str()),
        )]))
    }

    async fn get(&self, url: String) -> Result<CallToolResult, ErrorData> {
        self.call(self.http_client.get(url)).await
    }

    #[allow(dead_code)]
    async fn post<T: Serialize + ?Sized>(
        &self,
        url: String,
        json: &T,
    ) -> Result<CallToolResult, ErrorData> {
        self.call(self.http_client.post(url).json(json)).await
    }

    async fn call(&self, request_builder: RequestBuilder) -> Result<CallToolResult, ErrorData> {
        // Call and get the response
        let response = self.call_raw(request_builder).await?;

        // Parse the response
        let response_json: Value = match response.json() {
            Ok(response_json) => response_json,
            Err(error) => {
                return Err(ErrorData::internal_error(
                    format!("Trustify API JSON error: {:?}", error),
                    None,
                ));
            }
        };

        Ok(CallToolResult::success(vec![ContentBlock::json(
            response_json,
        )?]))
    }

    async fn post_raw<T: Serialize + ?Sized>(
        &self,
        url: String,
        json: &T,
    ) -> Result<Response, ErrorData> {
        self.call_raw(self.http_client.post(url).json(json)).await
    }

    async fn call_raw(&self, request_builder: RequestBuilder) -> Result<Response, ErrorData> {
        // Send the request
        let response = match request_builder.bearer_auth(self.get_bearer().await).send() {
            Ok(response) => response,
            Err(error) => {
                return Err(ErrorData::internal_error(
                    format!("Trustify API returned error: {error:?}"),
                    None,
                ));
            }
        };

        // Check if the request was successful
        if !response.status().is_success() {
            return Err(ErrorData::internal_error(
                format!("Trustify API returned status code: {}", response.status()),
                None,
            ));
        }

        Ok(response)
    }
}

#[tool_handler]
impl ServerHandler for Trustify {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .build(),
        )
        .with_protocol_version(ProtocolVersion::V_2025_03_26)
        .with_server_info(Implementation::new(
            format!("{}-{}", env!("CARGO_PKG_NAME"), env!("CARGO_CRATE_NAME")),
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions("This server provides tools for interacting with a Trustify remote instance. The tools are able to retrieve info about the Trustify instance itself, the list of the SBOMs ingested, the packages and the vulnerabilities related to each SBOM. Further it can retrieve the vulnerabilities information ingested. More information about Trustify at https://github.com/trustification/trustify")
    }
}
