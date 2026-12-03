import re
import sys
from pathlib import Path


def validate_terraform_cde(tf_path: Path) -> list[str]:
    """Audit Terraform CDE network definitions against PCI DSS v4.0.1 Req 1.2 & 1.3 rules."""
    if not tf_path.exists():
        return [f"CRITICAL: Terraform file not found at {tf_path}"]

    content = tf_path.read_text(encoding="utf-8")
    violations = []

    # Check 1: Block unrestricted 0.0.0.0/0 ingress in CDE security groups
    if re.search(r'cidr_ipv4\s*=\s*"0\.0\.0\.0/0"', content):
        violations.append(
            "PCI-DSS-1.2.1 VIOLATION: Unrestricted 0.0.0.0/0 CIDR detected in security group rules."
        )

    # Check 2: Ensure Out-of-Scope Corporate VPC (192.0.2.0/24) has zero ingress to CDE
    ingress_blocks = re.findall(
        r'resource\s+"aws_vpc_security_group_ingress_rule"[^{]*\{([^}]*)\}',
        content,
        re.DOTALL,
    )
    for block in ingress_blocks:
        if "192.0.2.0/24" in block:
            violations.append(
                "PCI-DSS-1.3.1 VIOLATION: Out-of-scope corporate CIDR (192.0.2.0/24) permitted in CDE ingress."
            )

    # Check 3: Verify public IP auto-assignment is explicitly disabled on CDE subnets
    if "map_public_ip_on_launch = false" not in content:
        violations.append(
            "PCI-DSS-1.3.1 VIOLATION: CDE subnet must explicitly set map_public_ip_on_launch = false."
        )

    # Check 4: Verify no VPC peering connects Corporate and CDE VPCs
    if "aws_vpc_peering_connection" in content:
        violations.append(
            "PCI-DSS-1.1.2 VIOLATION: Direct VPC peering detected; breaks CDE network isolation."
        )

    return violations


def main():
    tf_file = Path(__file__).parent / "terraform" / "main.tf"
    print(f"Auditing PCI DSS v4.0.1 Network Segmentation: {tf_file}\n")

    violations = validate_terraform_cde(tf_file)

    if violations:
        print("AUDIT FAILED — Segmentation Boundary Violations Found:")
        for v in violations:
            print(f"  [X] {v}")
        sys.exit(1)

    print("AUDIT PASSED — All PCI DSS v4.0.1 CDE Boundary Controls Verified:")
    print("  [✓] Zero unrestricted 0.0.0.0/0 ingress rules")
    print("  [✓] Out-of-scope Corporate VPC (192.0.2.0/24) isolated from CDE")
    print("  [✓] CDE private subnet disables public IP assignment")
    print("  [✓] No unauthorized VPC peering connections present")


if __name__ == "__main__":
    main()