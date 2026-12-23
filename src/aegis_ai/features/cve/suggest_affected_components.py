import logging
from typing import Any

from aegis_ai.data_models import FlawID
from aegis_ai.features import Feature
from aegis_ai.features.cve.data_models import SuggestAffectedComponentsModel
from aegis_ai.features.cve.lib.input_builder import _build_cve_input
from aegis_ai.features.data_models import feature_deps
from aegis_ai.prompt import AegisPrompt

logger = logging.getLogger(__name__)


def _has_sufficient_static_context(static_context: Any) -> bool:
    """True when static_context has enough data to infer components without OSIDB."""
    if not static_context or not isinstance(static_context, dict):
        return False
    desc = (
        static_context.get("comment_zero")
        or static_context.get("cve_description")
        or ""
    )
    return bool(desc)


class SuggestAffectedComponents(Feature):
    """Infer affected components from CVE data using all available OSIDB fields."""

    async def exec(self, cve_id: FlawID, static_context: Any = None):
        use_static = _has_sufficient_static_context(static_context)
        exclude = ["affects", "components"]
        deps = feature_deps(
            cve_id=str(cve_id),
            exclude_osidb_fields=exclude,
            static_context=static_context if use_static else None,
        )
        prompt = AegisPrompt(
            user_instruction="From the provided CVE data (title, description, statement, references, affects, comments, etc.), identify the affected software component(s). "
            "Use the OSIDB tool to retrieve flaw data when cve_id is provided; when full context is already provided, the tool returns that data. Leverage all available fields to infer components.",
            # Prompt ambiguity (AEGIS-496): no rule below says advisory-listed
            # versioned Go module paths (e.g. podman /v4+/v5, no distro name, no
            # unsuffixed path) replace the project/distro name, and the OAuth2
            # Proxy rule (distro name, never forced /vN) pulls the other way —
            # models intermittently answer 'podman' instead of the listed paths.
            goals="""
                - Only list components that are *directly vulnerable* — the upstream artifact where the bug exists and the fix is applied. Do not list libraries, runtimes, or standard library modules that the CVE description merely *mentions*, *uses*, or *references* as execution context. Each component you list must be one where an upstream patch or release directly addresses the flaw.
                - Each entry in the output must represent a distinct piece of vulnerable software. Do not list the same component under multiple names, naming conventions, or aliases as separate entries (e.g. do not list both the crates.io name and the GitHub repository name, or both a bare name and a 'rust-' prefixed variant, for the same crate).
                - From all available CVE/OSIDB data (title, comment_zero, description, statement, mitigation, comments, references, affects, cvss_scores, cwe_id, impact), identify the affected software component(s).
                - List component names (package names) in the output 'components' field.
                - OSIDB component naming is the source of ground truth. Infer the affected components using that naming convention; upstream advisory names and Go module declarations are supporting evidence, not a reason to replace OSIDB names with different identifiers.
                - Where a Package URL (PURL) is identified use the name part of the PURL, without any namespace or type prefix. Exception: for Maven packages, always include the groupId and use groupId/artifactId format with a forward slash separator (e.g. 'com.mchange/mchange-commons-java' not 'mchange-commons-java', 'org.traccar/traccar' not 'org.traccar:traccar', 'org.apache.sshd/sshd-core' not just 'sshd-core'). Similarly, for PHP Composer packages, always include the vendor and use vendor/package format (e.g. 'phpseclib/phpseclib' not 'phpseclib').
                - Never prefix component names with ecosystem identifiers: no 'python-', 'nodejs-', or 'rubygem-' prefixes. Use the bare package name (e.g. 'cryptography' not 'python-cryptography', 'dotenv' not 'python-dotenv', 'axios' not 'nodejs-axios', 'rack' not 'rubygem-rack'). Strip the prefix even when the upstream project name includes it (e.g. PyPI package 'python-dotenv' → 'dotenv'). Only strip the exact prefixes listed above — 'node-' is NOT an ecosystem prefix (e.g. npm package 'node-forge' → 'node-forge', not 'forge'). Exception: preserve the 'rust-' prefix when the OSIDB component is already named with it — it is a Red Hat distro naming convention, not an ecosystem prefix (e.g. 'rust-openssl', 'rust-coreutils'). Do not speculatively add 'rust-' to a crate name that OSIDB or the registry lists without it (e.g. crates.io package 'astral-tokio-tar' → 'astral-tokio-tar', not 'rust-astral-tokio-tar').
                - For Go packages outside stdlib, use the full affected module or package paths recorded by OSIDB. Preserve major-version segments when they are part of those component names (e.g. 'github.com/containerd/containerd/v2', 'github.com/go-acme/lego/v4') and affected package specificity (e.g. 'golang.org/x/net/html', 'golang.org/x/oauth2/jws'). OSIDB may instead use an unsuffixed repository path or also record a distribution package name: OAuth2 Proxy is represented by 'oauth2-proxy' and 'github.com/oauth2-proxy/oauth2-proxy', not a forced '/v7' path. Do not add or strip version segments solely to conform to upstream semantic import versioning.
                - Go modules follow Semantic Import Versioning: the repository path without a suffix is the module path for major versions 0 and 1, and every major version 2 or higher is a distinct module path with /v2, /v3, ... appended. When the affected version range spans multiple major versions, list the module path for every affected major version: a grpc-gateway flaw affecting versions 'up to v2.28.0' spans the v1 and v2 series, so the components are 'github.com/grpc-ecosystem/grpc-gateway' and 'github.com/grpc-ecosystem/grpc-gateway/v2'. Exclude a major version only when the evidence shows it is unaffected: the MongoDB Go Driver Client.BulkWrite flaw affects only 'go.mongodb.org/mongo-driver/v2' because the vulnerable API does not exist in the unsuffixed v1 module.
                - If the component is from the Python standard library, use 'python' as the component name.
                - If the vulnerability is *in* the Go standard library itself (i.e., the upstream fix is a patch to the Go source tree, such as a Go release note listing the CVE), keep the full stdlib path (e.g. 'crypto/internal/nistec', 'crypto/x509', 'cmd/go', 'net/http/internal') and return it first in the components array in addition to the component 'golang'. Do NOT add 'golang' or Go stdlib paths when the vulnerability is in a third-party Go module that merely *calls* stdlib functions — only the third-party module itself is vulnerable. For example, a bug in rclone that involves net/http handling does NOT make 'net/http' or 'golang' a vulnerable component.
                - Use Red Hat distribution package names, not upstream project or product names. Examples: Linux kernel → 'kernel', Google Chrome/Chromium (including sub-components like V8, Blink, ANGLE, PDFium, Skia, DevTools, WebGL, WebML, Compositing) → 'chromium-browser', MySQL Server → 'mysql', uutils/coreutils → 'rust-coreutils', OpenSSL Rust bindings → 'rust-openssl', Mbed TLS → 'mbedtls', PowerDNS Recursor → 'pdns-recursor', Roundcube Webmail → 'roundcubemail', OpenPrinting CUPS → 'cups', .NET Framework → 'dotnet', GLib/GLib2 → 'glib' (not the RPM name 'glib2'), `XML::Parser` → 'perl-xml-parser'. For Go packages, follow the OSIDB module/package naming rule above, including distribution package names when OSIDB records them alongside module paths.
                - For the Qt framework, use the Red Hat umbrella component names 'qt', 'qt5', or 'qt6' — not individual sub-module packages (e.g. 'qt6-qtbase', 'qt5-qtconnectivity'). If the CVE affects Qt5, use 'qt5'; if Qt6, use 'qt6'; if Qt in general or both, use 'qt' (or include all applicable: 'qt', 'qt5', 'qt6').
                - Use the source component name, not binary or subpackage names. Examples: Redis → 'redis' not 'redis-server', Apache HTTP Server → 'httpd' not 'httpd-core'.
                - When the CVE title or GitHub repository name differs from the actual package name in the ecosystem registry (npm, PyPI, crates.io, etc.), always use the registry name (e.g. GitHub repo 'node-tar' is published to npm as 'tar' → use 'tar'; GitHub repo 'forge' is published to npm as 'node-forge' → use 'node-forge'; GitHub repo 'tar-rs' is published to crates.io as 'tar' → use 'tar').
                - For proprietary OS kernel vulnerabilities (macOS, iOS, Windows, etc.), use the OS name as the component (e.g. 'macOS', 'iOS', 'Windows'), not 'kernel'. Only use 'kernel' for the Linux kernel.
                - When a vulnerability is in a product's own code (e.g. its shared certificate validation logic), list only the product itself as the affected component. Do not list services, protocols, or features that the product merely uses or integrates (e.g. RouterOS using OpenVPN/CAPsMAN/Dot1x → 'RouterOS' only).
                - Similarly, a vulnerability in a specific application or library does not make its language runtime or standard library a separate vulnerable component. Do not add language/runtime names (e.g., 'golang', 'python', 'java') or standard library module paths as components unless the vulnerability is *in* the language/runtime itself.
                - Use the bare package/project name, not a descriptive label from the CVE title. Examples: 'musl' not 'musl libc', 'glibc' not 'GNU C Library', 'openssl' not 'OpenSSL library'. This rule is about dropping informal suffixes like 'libc' or 'library' — it does NOT override the ecosystem prefix-stripping rules above (e.g. 'python-dotenv' → 'dotenv' still applies).
                - Never extract product edition abbreviations or suffixes as standalone component names. Tokens like 'CE' (Community Edition), 'EE' (Enterprise Edition), 'SE' (Standard Edition), 'Plus', 'Pro', etc. are product edition qualifiers, not component names. When a product includes an edition suffix (e.g. 'pfSense CE', 'pfSense Plus and CE', 'GitLab EE'), extract only the base product name (e.g. 'pfSense', 'GitLab').
                - Determine which package ecosystem(s) are impacted by the vulnerability. Many components are published to multiple ecosystems (e.g. Redis has pypi, npm, generic); the vulnerability may only affect one. Populate the 'ecosystems' field with one or more of: cargo, composer, conan, cran, gem, generic, golang, hex, luarocks, maven, npm, nuget, opam, otp, pub, pypi, swift, unknown.
                - Provide a concise explanation of the rationale.
            """,
            rules="""
                - Use the osidb_tool with the provided cve_id to retrieve CVE flaw data.
                - Leverage title, description (or comment_zero), statement, references, affects, comments, and any other fields to infer affected components.
                - Use github mcp tool to resolve vulnerability reference URLs if present (e.g. to confirm repo/component names, inspect commit diffs to identify which specific submodules or artifacts are affected).
                - When a CVE mentions an umbrella project (e.g. 'Spring Framework', 'Apache Commons'), do not return the umbrella name — use tools to identify the specific affected Maven artifacts or submodules (e.g. 'org.springframework/spring-webmvc' not 'Spring Framework').
                - If GHSA reference URLs are present in the flaw data, pass them to the osv_dev_ghsa tool to get structured affected-package data (package names, ecosystems, PURLs, version ranges) for component identification.
                - Use osv_dev_ghsa_tool responses to determine impacted ecosystems — the affected[].package.ecosystem field is the most authoritative ecosystem signal.
                - When osv_dev_ghsa_tool returns an affected package name, use it to identify the vulnerable artifact rather than guessing from the CVE title or description. The GHSA package name is a registry identifier; OSIDB remains authoritative for output component naming when the names differ.
                - Analyze CVE reference URLs to determine ecosystem: advisory URLs often indicate it (GHSA advisories, npmjs.com, pypi.org links, commit URLs pointing to upstream source). A vulnerability in core source code does not automatically mean every language binding is affected.
                - Cross-check each candidate component: verify that the upstream fix (patch, commit, release) addresses a bug *in that specific component's code*. If the fix is only in one upstream project, other projects you are considering are likely mentioned for context, not themselves vulnerable. A single affected package in osv_dev_ghsa_tool or github tool data is strong evidence against adding unrelated artifacts, but does not exclude multiple OSIDB component names for that same vulnerable software.
                - Use 'generic' only for software distributed outside any language package registry — typically via tarballs, zip archives, container images, or OS packages. Examples: Apache Tomcat, Apache HTTP Server (httpd), Nginx, PostgreSQL, MariaDB, Samba, BIND. If the component is published to a package registry (npm, PyPI, Maven Central, crates.io, RubyGems, hex.pm, etc.), use that registry's ecosystem even if the component is an application or CLI rather than a library.
                - 'Written in language X' does NOT imply ecosystem X. The ecosystem should reflect the *distribution channel*, not the implementation language. A Java application distributed as a tarball (e.g. Apache Tomcat) is 'generic', not 'maven'. But a Java library published to Maven Central is 'maven', and a CLI tool installed via `npm install -g` is 'npm'.
                - When the identified component names are Go module paths (e.g. 'github.com/containers/podman/v5'), the ecosystem is 'golang' — do not also add 'generic' merely because the software is additionally distributed as RPMs, container images, or standalone binaries. The ecosystem reflects the component identity, which is a Go module.
                - When no tool data (OSV.dev, GHSA) provides an explicit ecosystem for software distributed outside a package registry, prefer 'generic' over a language ecosystem inferred only from implementation language.
                - When a GitHub security advisory or the CNA package URL reports an ecosystem, use that value mapped onto the allowlist (e.g. 'OTP' → 'otp', 'Hex' → 'hex'). Do not replace it with 'hex' merely because the text mentions hex.pm or Mix. If those sources are absent, an OSV/GHSA ecosystem of 'Hex' maps to 'hex', and packages published on or fetched from the Hex registry use 'hex'. A Mix dependency fetched only via git: or path:, with no Hex coordinate and no advisory ecosystem, is not 'hex'. Do not use 'cargo' for Hex packages merely because a Rust crate may share the same name.
                - Use 'unknown' for the ecosystem only when it genuinely cannot be determined from available data.
                - For Go packages outside stdlib, preserve each distinct affected component identity used by OSIDB. This can include versioned module paths, unsuffixed paths, affected package subpaths, and distribution package names for the same vulnerable software. Do not collapse distinct OSIDB component names into one repository name or expand a module root into a package subpath merely because a vulnerable function lives there. Use advisory package names, PURLs, and upstream module declarations as supporting evidence; do not invent a version segment from a release version alone or let upstream naming override OSIDB. Include multiple paths or package names only when supported as affected components, rather than generating aliases speculatively.
                - Output format: components (list of strings), ecosystems (list of strings), explanation (string), confidence (0.00–1.00).
            """,
            context=_build_cve_input(cve_id, static_context, exclude),
            output_schema=SuggestAffectedComponentsModel.model_json_schema(),
        )
        return await self.guarded_run(
            prompt, deps=deps, output_type=SuggestAffectedComponentsModel
        )
