//! npm, PyPI, OCI and crates.io adapters (DEC-E1-ADAPTER-QUEUE). Install metadata and
//! publication are separate closed operations. Requests never follow redirects, and errors
//! never return a registry's raw body. Package names are pinned by the creator's policy.
use super::schema::{AdapterManifest, crates_io, fixed_error, npm, oci, outside, pypi};
use super::{BoundAdapter, Finish, HttpPlan, Plan, PlanInput, StepResult};
use crate::Result;
use http::{HeaderValue, Method, header};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Publication metadata is supplied by the package author, never invented by the proxy.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CratePublication {
    pub description: String,
    pub license: Option<String>,
    pub dependencies: Vec<CrateDependency>,
    pub features: BTreeMap<String, Vec<String>>,
    #[serde(with = "serde_bytes")]
    pub archive: Vec<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrateDependency {
    pub name: String,
    pub version_req: String,
    pub features: Vec<String>,
    pub optional: bool,
    pub default_features: bool,
    pub target: Option<String>,
    pub kind: DependencyKind,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DependencyKind {
    Normal,
    Build,
    Dev,
}

/// OCI publication content. Descriptors use only the immutable digest, size and media type;
/// external descriptor URLs and embedded authorization material have no representable field.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OciManifest {
    pub config: Descriptor,
    pub layers: Vec<Descriptor>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Descriptor {
    pub digest: String,
    pub size: u64,
    pub media_type: String,
}

pub(crate) fn adapters() -> Vec<Arc<dyn BoundAdapter>> {
    [
        &npm::MANIFEST,
        &pypi::MANIFEST,
        &oci::MANIFEST,
        &crates_io::MANIFEST,
    ]
    .into_iter()
    .map(|manifest| Arc::new(Adapter(manifest)) as Arc<dyn BoundAdapter>)
    .collect()
}
struct Adapter(&'static AdapterManifest);
fn fields<'a>(input: &'a PlanInput<'_>) -> Result<(&'a str, &'a str)> {
    use rtk_secrets::policy::Parameter;
    let Some(Parameter::Text(package)) = input.params.get("package") else {
        return Err(outside());
    };
    let Some(Parameter::Text(version)) = input.params.get("version") else {
        return Err(outside());
    };
    if package.is_empty()
        || package.len() > 256
        || package
            .split('/')
            .any(|p| p.is_empty() || matches!(p, "." | ".."))
        || !package
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'/' | b'.' | b'_' | b'-'))
        || version.is_empty()
        || matches!(version.as_str(), "." | "..")
        || version.len() > 128
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(outside());
    }
    Ok((package, version))
}
fn descriptor(d: &Descriptor) -> Result<serde_json::Value> {
    let digest = d.digest.strip_prefix("sha256:").ok_or_else(outside)?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || d.size > 512 * 1024 * 1024
        || d.media_type.len() > 128
        || !d.media_type.starts_with("application/")
    {
        return Err(outside());
    }
    Ok(serde_json::json!({ "digest": d.digest, "size": d.size, "mediaType": d.media_type }))
}
impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        self.0
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        // Parse through the schema-generated operation, including the content digest.
        match self.0.id {
            "npm" => {
                npm::Operation::parse(input.operation.name, input.params)?;
            }
            "pypi" => {
                pypi::Operation::parse(input.operation.name, input.params)?;
            }
            "oci" => {
                oci::Operation::parse(input.operation.name, input.params)?;
            }
            "crates-io" => {
                crates_io::Operation::parse(input.operation.name, input.params)?;
            }
            _ => return Err(outside()),
        }
        let (package, version) = fields(input)?;
        let p = super::schema::encode_segment(package);
        let v = super::schema::encode_segment(version);
        let mut headers = vec![(header::ACCEPT, HeaderValue::from_static("application/json"))];
        let (method, path, body) = if input.operation.name == "install" {
            let path = match self.0.id {
                "npm" => format!("/{p}/{v}"),
                "pypi" => format!("/pypi/{p}/{v}/json"),
                "oci" => {
                    let repo = package
                        .split('/')
                        .map(super::schema::encode_segment)
                        .collect::<Vec<_>>()
                        .join("/");
                    headers[0].1 = HeaderValue::from_static(
                        "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
                    );
                    format!("/v2/{repo}/manifests/{v}")
                }
                "crates-io" => format!("/api/v1/crates/{p}/{v}"),
                _ => return Err(outside()),
            };
            (Method::GET, path, Vec::new())
        } else {
            let data = input.content.ok_or_else(outside)?;
            match self.0.id {
                "npm" => {
                    let filename = format!(
                        "{}-{version}.tgz",
                        package.rsplit('/').next().ok_or_else(outside)?
                    );
                    let integrity = format!(
                        "sha256-{}",
                        data_encoding::BASE64.encode(&rtk_crypto::sha256(data))
                    );
                    let metadata = serde_json::json!({ "_id": package, "name": package, "dist-tags": {"latest":version}, "versions": { version: {"name":package,"version":version,"dist":{"integrity":integrity}} }, "_attachments": {filename:{"content_type":"application/octet-stream","data":data_encoding::BASE64.encode(data),"length":data.len()}} });
                    headers.push((
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ));
                    (
                        Method::PUT,
                        format!("/{p}"),
                        serde_json::to_vec(&metadata).map_err(|_| outside())?,
                    )
                }
                "pypi" => {
                    // Boundary is derived from the public artifact and checked not to occur in it.
                    let boundary = format!(
                        "rtk-{}",
                        data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(data))
                    );
                    if data
                        .windows(boundary.len())
                        .any(|w| w == boundary.as_bytes())
                    {
                        return Err(outside());
                    }
                    let mut body = Vec::new();
                    for (name, value) in [
                        (":action", "file_upload"),
                        ("protocol_version", "1"),
                        ("name", package),
                        ("version", version),
                        ("filetype", "sdist"),
                        ("pyversion", "source"),
                        (
                            "sha256_digest",
                            &data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(data)),
                        ),
                    ] {
                        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes());
                    }
                    body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"content\"; filename=\"{package}-{version}.tar.gz\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
                    body.extend_from_slice(data);
                    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
                    headers.push((
                        header::CONTENT_TYPE,
                        HeaderValue::from_str(&format!("multipart/form-data; boundary={boundary}"))
                            .map_err(|_| outside())?,
                    ));
                    (Method::POST, "/legacy/".into(), body)
                }
                "oci" => {
                    let manifest: OciManifest = rtk_codec::from_slice_with_limits(
                        data,
                        rtk_codec::Limits {
                            max_size: 524288,
                            max_depth: 12,
                            max_seq_len: 1024,
                        },
                    )
                    .map_err(|_| outside())?;
                    if manifest.layers.len() > 256 {
                        return Err(outside());
                    }
                    let config = descriptor(&manifest.config)?;
                    let layers = manifest
                        .layers
                        .iter()
                        .map(descriptor)
                        .collect::<Result<Vec<_>>>()?;
                    let body=serde_json::to_vec(&serde_json::json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":config,"layers":layers})).map_err(|_|outside())?;
                    headers.push((
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/vnd.oci.image.manifest.v1+json"),
                    ));
                    let repo = package
                        .split('/')
                        .map(super::schema::encode_segment)
                        .collect::<Vec<_>>()
                        .join("/");
                    (Method::PUT, format!("/v2/{repo}/manifests/{v}"), body)
                }
                "crates-io" => {
                    let publication: CratePublication = rtk_codec::from_slice_with_limits(
                        data,
                        rtk_codec::Limits {
                            max_size: 524288,
                            max_depth: 12,
                            max_seq_len: 524288,
                        },
                    )
                    .map_err(|_| outside())?;
                    if publication.description.len() > 4096
                        || publication.dependencies.len() > 256
                        || publication.features.len() > 256
                        || publication.license.as_ref().is_some_and(|l| l.len() > 256)
                    {
                        return Err(outside());
                    }
                    let metadata=serde_json::to_vec(&serde_json::json!({"name":package,"vers":version,"deps":publication.dependencies,"features":publication.features,"description":publication.description,"license":publication.license})).map_err(|_|outside())?;
                    let mut body = (metadata.len() as u32).to_le_bytes().to_vec();
                    body.extend_from_slice(&metadata);
                    body.extend_from_slice(&(publication.archive.len() as u32).to_le_bytes());
                    body.extend_from_slice(&publication.archive);
                    headers.push((
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/octet-stream"),
                    ));
                    (Method::PUT, "/api/v1/crates/new".into(), body)
                }
                _ => return Err(outside()),
            }
        };
        Ok(Plan::Http(HttpPlan {
            method,
            path,
            headers,
            body,
            credential: true,
        }))
    }
    fn finish(&self, input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        let StepResult::Http {
            status: 200..=299,
            body,
        } = result
        else {
            return Err(fixed_error());
        };
        let (package, version) = fields(input)?;
        let projection = if input.operation.name == "publish" {
            serde_json::json!({"outcome":"published"})
        } else {
            let value: serde_json::Value =
                serde_json::from_slice(body).map_err(|_| fixed_error())?;
            let integrity = match self.0.id {
                "npm" => {
                    if value["name"] != package || value["version"] != version {
                        return Err(fixed_error());
                    }
                    let integrity = value["dist"]["integrity"]
                        .as_str()
                        .ok_or_else(fixed_error)?;
                    let (alg, encoded) = integrity.split_once('-').ok_or_else(fixed_error)?;
                    let n = match alg {
                        "sha256" => 32,
                        "sha512" => 64,
                        _ => return Err(fixed_error()),
                    };
                    if data_encoding::BASE64
                        .decode(encoded.as_bytes())
                        .map_err(|_| fixed_error())?
                        .len()
                        != n
                    {
                        return Err(fixed_error());
                    }
                    integrity.to_owned()
                }
                "pypi" => {
                    if value["info"]["name"] != package || value["info"]["version"] != version {
                        return Err(fixed_error());
                    }
                    let urls = value["urls"].as_array().ok_or_else(fixed_error)?;
                    if urls.is_empty() || urls.len() > 64 {
                        return Err(fixed_error());
                    }
                    let mut digests = urls
                        .iter()
                        .map(|u| sha256_text(&u["digests"]["sha256"]))
                        .collect::<Result<Vec<_>>>()?;
                    digests.sort();
                    digests.dedup();
                    digests.join(",")
                }
                "oci" => {
                    if value["schemaVersion"] != 2
                        || !value["layers"].is_array()
                        || !value["config"].is_object()
                    {
                        return Err(fixed_error());
                    }
                    data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(body))
                }
                "crates-io" => {
                    if value["version"]["crate"] != package || value["version"]["num"] != version {
                        return Err(fixed_error());
                    }
                    sha256_text(&value["version"]["checksum"])?
                }
                _ => return Err(outside()),
            };
            serde_json::json!({"package":package,"version":version,"integrity":integrity})
        };
        let project = match self.0.id {
            "npm" => npm::project,
            "pypi" => pypi::project,
            "oci" => oci::project,
            "crates-io" => crates_io::project,
            _ => return Err(outside()),
        };
        Ok(Finish::Output(project(input.operation.name, &projection)?))
    }
}
fn sha256_text(value: &serde_json::Value) -> Result<String> {
    let s = value.as_str().ok_or_else(fixed_error)?;
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(fixed_error());
    }
    Ok(s.to_owned())
}
