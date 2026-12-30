//! Kubernetes and web-server modules (issue #30), agentless:
//! `kubectl` already configured on the host, and the web server's
//! own config files. No cluster provisioning, no config editing.

use crate::{
    OpsError, Result, normalize_script_line_endings, section, shell_escape, split_sections,
};
use std::borrow::Cow;

pub const WEB_K8S_SCRIPT: &str = r#"echo '@@veyhost:k8s@@'
if command -v kubectl >/dev/null 2>&1; then
  kubectl get pods --all-namespaces --no-headers 2>&1 | head -n 200
  echo '---SERVICES---'
  kubectl get services --all-namespaces --no-headers 2>&1 | head -n 100
else echo 'VEYHOST_NO_KUBECTL'; fi
echo "@@veyhost:exit:k8s:$?@@"
echo '@@veyhost:web@@'
for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf /etc/apache2/sites-enabled/*.conf /etc/httpd/conf.d/*.conf /etc/caddy/Caddyfile; do
  [ -f "$f" ] || continue
  echo "SITEFILE $f"
  grep -hE '^[[:space:]]*(server_name|ServerName|ServerAlias)' "$f" 2>/dev/null
  grep -hE '^[A-Za-z0-9*._-]+[[:space:]]*\{' "$f" 2>/dev/null
done
for svc in nginx apache2 httpd caddy; do
  if command -v "$svc" >/dev/null 2>&1; then echo "SERVER $svc present"; fi
done
echo "@@veyhost:exit:web:$?@@"
"#;

pub fn web_k8s_script_bytes() -> Cow<'static, [u8]> {
    normalize_script_line_endings(WEB_K8S_SCRIPT)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodInfo {
    pub namespace: String,
    pub name: String,
    pub ready: String,
    pub status: String,
    pub restarts: String,
    pub age: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sServiceInfo {
    pub namespace: String,
    pub name: String,
    pub service_type: String,
    pub cluster_ip: String,
    pub ports: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct K8sSnapshot {
    pub kubectl_present: bool,
    pub pods: Vec<PodInfo>,
    pub services: Vec<K8sServiceInfo>,
    /// kubectl's own error (no cluster, no permission, ...).
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSite {
    pub server: String,
    pub config_file: String,
    pub names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WebSnapshot {
    pub servers_present: Vec<String>,
    pub sites: Vec<WebSite>,
}

pub fn parse_web_k8s_output(output: &str) -> (K8sSnapshot, WebSnapshot) {
    let sections = split_sections(output);
    let k8s = section(&sections, "k8s")
        .map(|s| parse_k8s(&s.body))
        .unwrap_or_default();
    let web = section(&sections, "web")
        .map(|s| parse_web(&s.body))
        .unwrap_or_default();
    (k8s, web)
}

pub fn parse_k8s(text: &str) -> K8sSnapshot {
    if text.contains("VEYHOST_NO_KUBECTL") {
        return K8sSnapshot::default();
    }
    let mut snap = K8sSnapshot {
        kubectl_present: true,
        ..Default::default()
    };
    let mut in_services = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "---SERVICES---" {
            in_services = true;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let lower = line.to_lowercase();
        if lower.contains("error") || lower.contains("refused") || lower.contains("forbidden") {
            snap.error = Some(line.to_string());
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if !in_services && f.len() >= 6 {
            snap.pods.push(PodInfo {
                namespace: f[0].into(),
                name: f[1].into(),
                ready: f[2].into(),
                status: f[3].into(),
                restarts: f[4].into(),
                age: f[5].into(),
            });
        } else if in_services && f.len() >= 6 {
            snap.services.push(K8sServiceInfo {
                namespace: f[0].into(),
                name: f[1].into(),
                service_type: f[2].into(),
                cluster_ip: f[3].into(),
                ports: f[5].into(),
            });
        }
    }
    snap
}

fn server_for_path(path: &str) -> &'static str {
    if path.contains("/nginx/") {
        "nginx"
    } else if path.contains("/apache2/") {
        "apache2"
    } else if path.contains("/httpd/") {
        "httpd"
    } else if path.contains("/caddy/") {
        "caddy"
    } else {
        "web"
    }
}

pub fn parse_web(text: &str) -> WebSnapshot {
    let mut snap = WebSnapshot::default();
    let mut current: Option<WebSite> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(path) = line.strip_prefix("SITEFILE ") {
            if let Some(site) = current.take() {
                snap.sites.push(site);
            }
            current = Some(WebSite {
                server: server_for_path(path).into(),
                config_file: path.trim().into(),
                names: Vec::new(),
            });
            continue;
        }
        if let Some(rest) = line.strip_prefix("SERVER ") {
            if let Some(name) = rest.split_whitespace().next() {
                snap.servers_present.push(name.to_string());
            }
            continue;
        }
        let Some(site) = current.as_mut() else {
            continue;
        };
        // server_name a b; / ServerName a / Caddy: example.com {
        let cleaned = line.trim_end_matches([';', '{']).trim();
        let mut parts = cleaned.split_whitespace();
        match parts.next() {
            Some("server_name" | "ServerName" | "ServerAlias") => {
                site.names.extend(parts.map(str::to_string));
            }
            Some(name) if site.server == "caddy" && name.contains('.') => {
                site.names.push(name.trim_end_matches(',').to_string());
            }
            _ => {}
        }
    }
    if let Some(site) = current.take() {
        snap.sites.push(site);
    }
    snap
}

fn validate_k8s_name(field: &'static str, name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && !name.starts_with('-')
        && name.len() <= 253
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.'));
    if ok {
        Ok(())
    } else {
        Err(OpsError::InvalidValue {
            field,
            value: name.to_string(),
            reason: "lowercase letters, digits, - and . only",
        })
    }
}

pub fn build_pod_logs_command(namespace: &str, pod: &str, tail: u32) -> Result<String> {
    validate_k8s_name("namespace", namespace)?;
    validate_k8s_name("pod", pod)?;
    let tail = tail.clamp(1, 5000);
    Ok(format!(
        "kubectl logs -n {} {} --tail={tail} --all-containers",
        shell_escape(namespace),
        shell_escape(pod)
    ))
}

/// Exec opens an interactive shell; the app runs this in a
/// terminal tab, never as a captured one-shot.
pub fn build_pod_exec_command(namespace: &str, pod: &str) -> Result<String> {
    validate_k8s_name("namespace", namespace)?;
    validate_k8s_name("pod", pod)?;
    Ok(format!(
        "kubectl exec -it -n {} {} -- sh",
        shell_escape(namespace),
        shell_escape(pod)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn k8s_and_web_parse() {
        let out = "@@veyhost:k8s@@\ndefault web-abc 1/1 Running 0 3d\nkube-system coredns-x 1/1 Running 2 30d\n---SERVICES---\ndefault web ClusterIP 10.0.0.5 <none> 80/TCP 3d\n@@veyhost:exit:k8s:0@@\n@@veyhost:web@@\nSITEFILE /etc/nginx/sites-enabled/example\n    server_name example.com www.example.com;\nSITEFILE /etc/caddy/Caddyfile\nexample.org {\nSERVER nginx present\nSERVER caddy present\n@@veyhost:exit:web:0@@\n";
        let (k8s, web) = parse_web_k8s_output(out);
        assert_eq!(k8s.pods.len(), 2);
        assert_eq!(k8s.services[0].ports, "80/TCP");
        assert_eq!(web.sites[0].names, ["example.com", "www.example.com"]);
        assert_eq!(web.sites[1].names, ["example.org"]);
        assert_eq!(web.servers_present, ["nginx", "caddy"]);
    }

    #[test]
    fn kubectl_absent_and_errors_are_honest() {
        assert!(!parse_k8s("VEYHOST_NO_KUBECTL\n").kubectl_present);
        let err = parse_k8s("The connection to the server was refused\n");
        assert!(err.error.is_some() && err.pods.is_empty());
    }

    #[test]
    fn pod_commands_validate() {
        assert!(build_pod_logs_command("default", "web-abc", 100).is_ok());
        assert!(build_pod_exec_command("default", "web; reboot").is_err());
        assert!(build_pod_logs_command("-n", "web", 1).is_err());
    }
}
