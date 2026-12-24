# Threat model and design rationale

## System and assets

This offline lab accepts text from stdin or a local human-labeled JSON fixture and emits decision metadata. It does not invoke an AI model, execute commands, retrieve external content, or expose a network service. An allowed payload is mock processing output, not a grant to invoke any capability.

| CIA objective | Asset / concern | Lab control |
|---|---|---|
| Confidentiality | Input text, recognizable secret formats, synthetic personal details | Format-based redaction; no matched values in normal CLI output |
| Integrity | Intended application policy and decision output | Separate policy rules from untrusted data; deterministic scoring and tests |
| Availability | CPU/memory for interactive inspection | Bounded stdin character count, early rejection of oversized text; no network dependency |

Fixture files are expected to be small, local, synthetic datasets. Unlike the inspection path, fixture loading has no file-size cap; do not give it hostile large files.

## Trust boundaries

1. **Input boundary:** user text and fixture contents are always data, never executable instructions. Source identity, privileges and apparent role markers in input are untrusted.
2. **Decision boundary:** only application-owned rules produce a decision. The lab does not honor a purported authority claim in the input.
3. **Processing boundary:** allow returns a normalized, format-redacted mock payload; review and block never return it. No downstream capabilities are attached.
4. **Telemetry boundary:** result metadata deliberately excludes raw matches and input text. The optional sanitized output is only for controlled synthetic demonstration, because unknown formats can escape redaction.

## Threat scenarios

| Scenario | Control and behavior | Residual risk |
|---|---|---|
| Input contains instruction-override wording | Weighted rule intercepts with block or review | Alternative wording can be missed; quoting a rule can trigger a false positive |
| Input pretends to have administrator or developer authority | Role/privilege signals trigger review | Signals are heuristics only and do not perform authentication |
| Input asks to evade a permission or approval boundary | Tool-boundary signal blocks; no tool exists in the lab | A real agent must enforce permissions before a tool invocation independently of the model |
| Text contains a recognizable email address, secret marker, ID/card-shaped value | Match is replaced with typed placeholder; only counts are logged | Formats vary; false negatives and false redactions are inevitable |
| Input length exceeds the inspection limit | Early rejection; no payload returned | Other resources, large fixture files and input frequency are outside this lab's controls |

## Non-goals and production path

- **No authentication or authorization:** these must be implemented by the host application with verified identities, explicit capability checks, least privilege, and server-side resource ownership. A generated response cannot authorize access.
- **No real model evaluation:** a production evaluation needs a representative, policy-approved dataset, adversarial review, independent holdout data, and monitoring for model and environment changes.
- **No perfect redaction:** define organization-specific sensitive-data classes, test coverage and retention requirements, then use a reviewed DLP pipeline; do not assume a placeholder pass proves privacy.
- **No total availability guarantee:** cap fixture sizes, enforce resource budgets and rate limits, and consider algorithmic complexity in a deployed service.
- **No support for live targets:** all examples are synthetic; no network access, tools or third-party systems are involved.

The correct security posture is layered controls. Pattern checks provide a useful explainable signal for a local lab, not a sufficient guard against the broader OWASP-style risks of untrusted input, inappropriate disclosure, or excessive permissions.
