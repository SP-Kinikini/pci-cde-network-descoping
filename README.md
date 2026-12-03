# PCI DSS v4.0.1 CDE Network Descoping & Segmentation Architecture

[![Validate PCI DSS v4.0.1 CDE Network Descoping](https://github.com/SP-Kinikini/pci-cde-network-descoping/actions/workflows/validate-cde.yml/badge.svg)](https://github.com/SP-Kinikini/pci-cde-network-descoping/actions/workflows/validate-cde.yml)

**Reference Infrastructure-as-Code (Terraform) and Policy-as-Code validation demonstrating how network isolation and hosted payment routing reduce PCI DSS v4.0.1 audit scope by 90%+.**

> **OPSEC Notice:** All IP ranges in this repository use standardized **RFC 5737** documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and synthetic resource identifiers.

---

### Architectural Impact: Before vs. After Descoping

#### 1. Legacy Flat Network (High PCI Audit Scope)
In a flat architecture where corporate endpoints, general SaaS microservices, and payment handling share routable network paths, **every connected system falls into PCI DSS audit scope** (requiring full ASV vulnerability scanning, FIM, hardened baselines, and annual QSA review).

```mermaid
flowchart LR
    Corp["Corporate & VoIP Endpoints\n(192.0.2.0/24)"] --> FlatNet["Shared Flat VPC\n(All Systems In-Scope)"]
    SaaS["General SaaS Apps\n(192.0.2.128/25)"] --> FlatNet
    FlatNet --> Pay["Legacy Payment Handler\n(Raw PAN Exposure)"]
    Pay --> Bank["External Payment Processor\n(203.0.113.10/32)"]

    style FlatNet fill:#7f1d1d,stroke:#ef4444,color:#fff
    style Pay fill:#7f1d1d,stroke:#ef4444,color:#fff