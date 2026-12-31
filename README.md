# llm-guardrail-proxy

<p align="left">
  <a href="https://github.com/AmirMA-git/llm-guardrail-proxy/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/llm-guardrail-proxy/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-161314?style=flat-square&logo=python&logoColor=E0A3AB" alt="Python" />
  <img src="https://img.shields.io/badge/Category-AI_Governance_%26_DLP-2FA37C?style=flat-square" alt="AI Governance" />
  <img src="https://img.shields.io/badge/Dependencies-Stdlib_Only-4E8CC9?style=flat-square" alt="Stdlib Only" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

**Zero-dependency defensive DLP gateway and Python SDK that redacts PII, internal IPs, API keys, and private key material before enterprise prompts leave your network to external LLM providers.**

---

## Overview & Motivation

Enterprise engineering teams adopting external LLM APIs face a recurring data-governance hazard: developers and automated agents inadvertently paste customer emails, internal RFC-1918 IP addresses, cloud access keys, JWTs, or private key blocks into prompt payloads.

`llm-guardrail-proxy` acts as a lightweight, zero-dependency policy boundary—either imported directly as a Python library or deployed as a local HTTP microservice (`POST /v1/sanitize`)—scrubbing sensitive tokens and emitting structured compliance audit counts before outbound dispatch.

## CLI Redaction Preview

<p align="center">
  <img src="docs/cli-preview.svg" alt="LLM Guardrail Proxy CLI Output" width="100%" />
</p>

## Key Capabilities

| Policy Control | Action | Detected Patterns |
| :--- | :--- | :--- |
| **Credential Scrubbing** | Redact inline | OpenAI API keys (`sk-...`), AWS access keys (`AKIA...`), GitHub tokens (`ghp_/gho_...`), JWTs |
| **PII & Network Hygiene** | Redact inline | Email addresses, payment card numbers, private RFC-1918 IPv4 addresses |
| **Hard Block Rules** | HTTP `422` / Exit `2` | PEM private key headers (`RSA`/`EC`/`OPENSSH`) and oversized prompt ceilings |
| **Audit Telemetry** | JSON response | Category-level redaction counts without logging raw secret values |

## Quick Start

```bash
git clone https://github.com/AmirMA-git/llm-guardrail-proxy.git
cd llm-guardrail-proxy

# Run unit tests
python3 -m unittest discover -s tests -v

# Start local sanitization gateway on 127.0.0.1:8090
python3 guardrail_cli.py serve --port 8090
```

### Example API Request

```bash
curl -s -X POST http://127.0.0.1:8090/v1/sanitize \
  -H "Content-Type: application/json" \
  -d '{"prompt":"Debug host 10.10.4.22 for ops@company.com with token ghp_1234567890abcdefghij"}'
```

## License

Released under the [MIT License](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).
