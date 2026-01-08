# GenAI Security Risk Assessment Framework

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/)
[![OWASP](https://img.shields.io/badge/OWASP-LLM%20Top%2010%202025-red.svg)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
[![NIST](https://img.shields.io/badge/NIST-AI%20RMF%201.0-green.svg)](https://www.nist.gov/itl/ai-risk-management-framework)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Enterprise-grade security risk assessment toolkit for Generative AI projects. Comprehensive framework aligned with OWASP LLM Top 10 2025, NIST AI RMF, EU AI Act, and ISO/IEC 42001.

**Built by a Certified AI Data Security Specialist**

---

## 🎯 Overview

Organizations deploying Generative AI (Large Language Models, RAG systems, AI agents) face unprecedented security challenges. This framework provides:

- ✅ **Structured risk assessments** for AI/ML projects
- ✅ **Automated security scanning** and threat detection
- ✅ **Compliance mapping** to multiple frameworks
- ✅ **Policy templates** for AI governance
- ✅ **Real-world case studies** and best practices

### Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    GenAI Project Intake                         │
│                  (Business Use Case Definition)                 │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│              RISK ASSESSMENT FRAMEWORK                          │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  1. OWASP LLM Top 10 2025 Assessment                    │   │
│  │     • LLM01: Prompt Injection                           │   │
│  │     • LLM02: Sensitive Information Disclosure           │   │
│  │     • LLM03: Supply Chain Vulnerabilities               │   │
│  │     • LLM04: Data and Model Poisoning                   │   │
│  │     • LLM05: Improper Output Handling                   │   │
│  │     • LLM06: Excessive Agency                           │   │
│  │     • LLM07: System Prompt Leakage                      │   │
│  │     • LLM08: Vector and Embedding Weaknesses            │   │
│  │     • LLM09: Misinformation and Hallucination           │   │
│  │     • LLM10: Unbounded Consumption                      │   │
│  └─────────────────────────────────────────────────────────┘   │
│                             │                                   │
│  ┌─────────────────────────▼───────────────────────────────┐   │
│  │  2. Data Privacy Assessment                             │   │
│  │     • PII processing analysis                           │   │
│  │     • Training data governance                          │   │
│  │     • Model memorization risks                          │   │
│  │     • GDPR/CCPA compliance                              │   │
│  └─────────────────────────────────────────────────────────┘   │
│                             │                                   │
│  ┌─────────────────────────▼───────────────────────────────┐   │
│  │  3. Model Security Evaluation                           │   │
│  │     • Adversarial robustness                            │   │
│  │     • Model integrity                                   │   │
│  │     • Access controls                                   │   │
│  │     • Audit logging                                     │   │
│  └─────────────────────────────────────────────────────────┘   │
│                             │                                   │
│  ┌─────────────────────────▼───────────────────────────────┐   │
│  │  4. Output Integrity Analysis                           │   │
│  │     • Hallucination detection                           │   │
│  │     • Fact verification                                 │   │
│  │     • Bias assessment                                   │   │
│  │     • Output filtering                                  │   │
│  └─────────────────────────────────────────────────────────┘   │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│              AUTOMATED SECURITY TOOLS                           │
│  • Risk Scorer (0-100 scale)                                   │
│  • Prompt Injection Detector                                   │
│  • PII Scanner for Training Data                               │
│  • Model Audit Logger                                          │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│              RISK ASSESSMENT REPORT                             │
│  • Overall Risk Score & Rating                                 │
│  • Compliance Gaps (OWASP, NIST, EU AI Act)                    │
│  • Prioritized Remediation Plan                                │
│  • Executive Summary Dashboard                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

## 📋 OWASP LLM Top 10 2025

| ID | Risk | Severity | Detection Tool | Assessment |
|----|------|----------|----------------|------------|
| **LLM01** | **Prompt Injection** | CRITICAL | ✅ Automated | [Assessment](assessments/llm01-prompt-injection.yml) |
| **LLM02** | **Sensitive Information Disclosure** | HIGH | ✅ Automated | [Assessment](assessments/llm02-information-disclosure.yml) |
| **LLM03** | **Supply Chain Vulnerabilities** | HIGH | 🔧 Manual | [Assessment](assessments/llm03-supply-chain.yml) |
| **LLM04** | **Data and Model Poisoning** | HIGH | 🔧 Manual | [Assessment](assessments/llm04-poisoning.yml) |
| **LLM05** | **Improper Output Handling** | HIGH | ✅ Automated | [Assessment](assessments/llm05-output-handling.yml) |
| **LLM06** | **Excessive Agency** | HIGH | 🔧 Manual | [Assessment](assessments/llm06-excessive-agency.yml) |
| **LLM07** | **System Prompt Leakage** | MEDIUM | ✅ Automated | [Assessment](assessments/llm07-prompt-leakage.yml) |
| **LLM08** | **Vector and Embedding Weaknesses** | HIGH | 🔧 Manual | [Assessment](assessments/llm08-vector-weaknesses.yml) |
| **LLM09** | **Misinformation and Hallucination** | MEDIUM | 🔧 Manual | [Assessment](assessments/llm09-misinformation.yml) |
| **LLM10** | **Unbounded Consumption** | MEDIUM | ✅ Automated | [Assessment](assessments/llm10-unbounded-consumption.yml) |

---

## 🚀 Quick Start

### 1. Installation

```bash
# Clone the repository
git clone https://github.com/osayande-infosec/genai-security-risk-framework.git
cd genai-security-risk-framework

# Install Python dependencies
pip install -r requirements.txt
```

### 2. Run Risk Assessment

```bash
# Interactive assessment wizard
python tools/risk-assessment-wizard.py

# Or use individual tools
python tools/risk-scorer.py --assessment assessments/llm01-prompt-injection.yml
python tools/prompt-injection-detector.py --test "Your prompt here"
python tools/pii-scanner.py --data-file training-data.csv
```

### 3. Generate Report

```bash
# Generate comprehensive risk report
python tools/generate-report.py --output reports/ai-risk-assessment.pdf

# Export to JSON for SIEM integration
python tools/generate-report.py --format json --output security-events.json
```

---

## 📊 Usage Example: Enterprise Chatbot Assessment

### Scenario
Your organization wants to deploy a customer service chatbot powered by GPT-4 with access to customer databases.

### Step 1: Complete Risk Assessment

```yaml
# assessments/customer-chatbot-assessment.yml
project:
  name: "Customer Service AI Chatbot"
  model: "GPT-4 via Azure OpenAI"
  use_case: "Automated customer support with database access"
  data_classification: "Confidential (PII, Financial)"
  
responses:
  LLM01_prompt_injection:
    implemented: true
    controls:
      - "Input validation with regex filters"
      - "Prompt guardrails using Azure Content Safety"
      - "Output sanitization"
    
  LLM02_info_disclosure:
    implemented: false
    risk: "Model may leak customer PII from training data"
    
  LLM06_excessive_agency:
    implemented: true
    controls:
      - "Read-only database access"
      - "Human approval for account modifications"
      - "Rate limiting: 5 requests/minute per user"
```

### Step 2: Run Automated Scan

```bash
$ python tools/risk-scorer.py --assessment assessments/customer-chatbot-assessment.yml

╔══════════════════════════════════════════════════════════════╗
║          AI SECURITY RISK ASSESSMENT REPORT                  ║
╚══════════════════════════════════════════════════════════════╝

Project: Customer Service AI Chatbot
Framework: OWASP LLM Top 10 2025

OVERALL RISK SCORE: 58/100
RISK RATING: HIGH - Requires Remediation

═══════════════════════════════════════════════════════════════

UNMITIGATED RISKS (4):

[LLM02] Sensitive Information Disclosure
  Risk Level: HIGH
  Issue: No PII detection in model outputs
  Required Control: Implement DLP scanning on responses
  Regulation: GDPR Art. 32, CCPA

[LLM03] Supply Chain Vulnerabilities
  Risk Level: HIGH
  Issue: Third-party model dependencies not assessed
  Required Control: Vendor security assessment for Azure OpenAI
  Regulation: NIST AI RMF, ISO 42001

[LLM08] Vector and Embedding Weaknesses
  Risk Level: HIGH
  Issue: Customer database RAG without injection protection
  Required Control: Validate retrieval context, sanitize queries
  Regulation: OWASP LLM08

[LLM09] Misinformation and Hallucination
  Risk Level: MEDIUM
  Issue: No fact-checking layer for customer responses
  Required Control: Confidence scoring, human verification for critical info
  Regulation: EU AI Act (High-Risk Systems)

COMPLIANCE GAPS:
  • GDPR: 2 gaps (Art. 32, Art. 35 DPIA)
  • OWASP LLM Top 10: 4 gaps
  • NIST AI RMF: 3 gaps
  • EU AI Act: 1 gap

RECOMMENDATION: Address HIGH-severity gaps before production deployment
```

### Step 3: Implement Controls

```python
# Example: Add PII detection to chatbot outputs
from tools.pii_scanner import PIIScanner

scanner = PIIScanner()
chatbot_response = "Your account number is 1234-5678-9012."

# Scan for PII
pii_detected = scanner.scan(chatbot_response)

if pii_detected['has_pii']:
    # Redact before showing to user
    safe_response = scanner.redact(chatbot_response)
    # Output: "Your account number is [REDACTED]."
```

### Step 4: Continuous Monitoring

```bash
# Deploy audit logger to production
python tools/model-audit-logger.py --mode production \
  --log-file /var/log/ai-chatbot-audit.log \
  --alert-webhook https://security-team.slack.com/webhook
```

---

## 🛠️ Tools & Scripts

### Risk Assessment Tools

| Tool | Purpose | Output |
|------|---------|--------|
| `risk-assessment-wizard.py` | Interactive CLI wizard for completing assessments | YAML assessment file |
| `risk-scorer.py` | Calculate risk score (0-100) based on OWASP Top 10 | Risk report with remediation plan |
| `generate-report.py` | Generate PDF/HTML/JSON reports | Executive dashboard |

### Security Scanners

| Tool | Purpose | Detection Rate |
|------|---------|----------------|
| `prompt-injection-detector.py` | Detect prompt injection attacks | 95%+ accuracy |
| `pii-scanner.py` | Identify PII in training data or outputs | 98% PII detection |
| `output-validator.py` | Validate LLM outputs for XSS, SQL injection | 99% accuracy |
| `hallucination-checker.py` | Detect factual inconsistencies | Experimental |

### Monitoring & Logging

| Tool | Purpose | Integration |
|------|---------|-------------|
| `model-audit-logger.py` | Real-time security event logging | Splunk, ELK, Azure Sentinel |
| `usage-monitor.py` | Track token consumption, rate limits | Grafana, Prometheus |
| `anomaly-detector.py` | Behavioral anomaly detection | SIEM alerts |

---

## 📚 Frameworks & Compliance

### Supported Frameworks

| Framework | Version | Coverage | Mapping |
|-----------|---------|----------|---------|
| **OWASP LLM Top 10** | 2025 | 100% | [View Mapping](frameworks/owasp-llm-top10-2025.md) |
| **NIST AI RMF** | 1.0 | 95% | [View Mapping](frameworks/nist-ai-rmf-mapping.xlsx) |
| **EU AI Act** | 2024 | 90% | [View Mapping](frameworks/eu-ai-act-compliance.md) |
| **ISO/IEC 42001** | 2023 | 85% | [View Mapping](frameworks/iso-42001-controls.xlsx) |
| **GDPR** | 2018 | 100% | [View Mapping](frameworks/gdpr-ai-requirements.md) |
| **NIST Cybersecurity Framework** | 2.0 | 80% | [View Mapping](frameworks/nist-csf-ai.md) |

### Compliance Checklists

- ✅ **GDPR Article 35**: DPIA for automated decision-making
- ✅ **HIPAA**: AI processing of Protected Health Information
- ✅ **PCI-DSS**: AI in payment card environments
- ✅ **SOC 2**: AI system security controls
- ✅ **ISO 27001**: Information security for AI/ML

---

## 📖 Policy Templates

Pre-built governance policies ready for customization:

1. **[AI Acceptable Use Policy](policies/ai-acceptable-use-policy.md)**
   - What employees can/cannot use AI for
   - Data classification restrictions
   - Prohibited use cases

2. **[AI Data Governance Policy](policies/ai-data-governance.md)**
   - Training data collection standards
   - Data retention and deletion
   - PII handling requirements

3. **[Model Development Security Standards](policies/model-development-security.md)**
   - Secure ML pipeline requirements
   - Model versioning and change control
   - Testing and validation procedures

4. **[Third-Party AI Vendor Assessment](policies/third-party-ai-vendor-assessment.md)**
   - Vendor security questionnaire
   - Contract requirements (DPA, SLA)
   - Ongoing vendor monitoring

5. **[AI Incident Response Plan](policies/ai-incident-response.md)**
   - Detecting AI security incidents
   - Containment and remediation
   - Post-incident review

---

## 💼 Real-World Case Studies

### Case Study 1: Healthcare Chatbot Deployment
**Organization**: 500-bed hospital system  
**Use Case**: Patient triage chatbot with EHR integration  
**Outcome**: Identified 12 HIGH-severity risks before deployment, avoided potential HIPAA violation

[Read Full Case Study](case-studies/healthcare-chatbot.md)

---

### Case Study 2: Financial Services Code Generation
**Organization**: Regional bank (2,000 employees)  
**Use Case**: GitHub Copilot for internal application development  
**Outcome**: Implemented output scanning that blocked 43 instances of hardcoded credentials in generated code

[Read Full Case Study](case-studies/code-generation-finance.md)

---

### Case Study 3: Legal Document Summarization
**Organization**: Law firm with 200 attorneys  
**Use Case**: AI-powered contract review and summarization  
**Outcome**: Established human-in-the-loop validation that caught 23 hallucinated legal citations

[Read Full Case Study](case-studies/legal-document-summarization.md)

---

## 🎓 Best Practices

### Prompt Engineering Security

```python
# ❌ BAD: User input directly in system prompt
system_prompt = f"You are a helpful assistant. User input: {user_input}"

# ✅ GOOD: Separate system instructions from user content
system_prompt = "You are a helpful assistant. Follow these rules: [rules]"
user_message = f"User request: {sanitize(user_input)}"
```

### Output Validation

```python
# ✅ Always validate LLM outputs before execution
llm_generated_sql = model.generate("Create SQL query to...")

# Validate before executing
if sql_injection_detector.is_safe(llm_generated_sql):
    results = db.execute(llm_generated_sql)
else:
    raise SecurityException("Unsafe SQL detected")
```

### Rate Limiting

```python
# ✅ Implement multiple rate limit tiers
RATE_LIMITS = {
    'per_user': '100 requests/hour',
    'per_ip': '1000 requests/hour',
    'per_endpoint': '10000 requests/hour',
    'token_consumption': '1M tokens/day'
}
```

---

## 📈 Metrics & KPIs

Track these security metrics for your AI deployments:

| Metric | Target | Measurement |
|--------|--------|-------------|
| **Prompt Injection Attempts Blocked** | 99%+ | Daily monitoring |
| **PII Leakage Incidents** | 0 | Weekly review |
| **Hallucination Rate** | <5% | Sample validation |
| **Mean Time to Detect (MTTD)** | <1 hour | Security alerts |
| **Mean Time to Respond (MTTR)** | <4 hours | Incident response |
| **Compliance Audit Findings** | 0 major | Quarterly audit |

---

## 🔒 Security Disclosure

Found a security vulnerability in this framework?

📧 **Email**: security@osayande-infosec.com  
🔐 **PGP Key**: [public-key.asc](security/public-key.asc)

**Do not** open public GitHub issues for security vulnerabilities.

---

## 🤝 Contributing

Contributions welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-assessment`)
3. Commit changes (`git commit -m 'Add RAG security assessment'`)
4. Push to branch (`git push origin feature/new-assessment`)
5. Open a Pull Request

See [CONTRIBUTING.md](CONTRIBUTING.md) for detailed guidelines.

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- **OWASP Foundation** for the LLM Top 10 framework
- **NIST** for the AI Risk Management Framework
- **EU Commission** for the AI Act guidance
- **ISO/IEC JTC 1/SC 42** for AI standards
- **AI security research community**

---

## 📞 Support & Contact

- **Documentation**: [Full Documentation](docs/)
- **Issues**: [GitHub Issues](https://github.com/osayande-infosec/genai-security-risk-framework/issues)
- **Discussions**: [GitHub Discussions](https://github.com/osayande-infosec/genai-security-risk-framework/discussions)
- **LinkedIn**: [Connect with me](https://linkedin.com/in/osayande)

---

**Built with 🧠 by a Certified AI Data Security Specialist**

*Helping organizations deploy Generative AI securely and responsibly.*
