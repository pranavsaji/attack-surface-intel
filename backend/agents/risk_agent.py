import logging
from dataclasses import dataclass
from typing import Optional

from agents.base_agent import BaseAgent
from models import RiskTier

logger = logging.getLogger(__name__)


@dataclass
class RiskFactors:
    """Inputs to the composite risk scoring model."""
    # Vulnerability severity (CVSS max across all CVEs on this asset)
    max_cvss: float = 0.0
    # Exposure: 1.0 = fully exposed (open ports, no WAF), 0.0 = not reachable
    exposure_score: float = 0.0
    # Asset criticality: 1.0 = stores PII/research data, 0.0 = static content
    criticality_score: float = 0.0
    # Configuration risk: misconfigs found (1.0 = many, 0.0 = none)
    config_risk: float = 0.0
    # Threat activity: in CISA KEV or active exploitation observed
    threat_activity: float = 0.0
    # Cert/crypto: 1.0 = expired/broken, 0.0 = A+ grade
    cert_risk: float = 0.0
    # Optional override for manual adjustment
    manual_override: Optional[float] = None


# Weights per the proposal specification
WEIGHTS = {
    "vuln_severity": 0.30,
    "exposure":      0.20,
    "criticality":   0.20,
    "config_risk":   0.15,
    "threat_activity": 0.10,
    "cert_risk":     0.05,
}


class RiskAgent(BaseAgent):
    """
    Computes a weighted 0–100 composite risk score for each asset.
    Maps CVSS scores and binary indicators to normalised 0–1 factors,
    then applies the proposal-specified weight table.
    """

    def compute_score(self, factors: RiskFactors) -> float:
        if factors.manual_override is not None:
            return max(0.0, min(100.0, factors.manual_override))

        # Normalise CVSS (0–10) → (0–1)
        vuln_norm = factors.max_cvss / 10.0

        raw = (
            WEIGHTS["vuln_severity"]   * vuln_norm +
            WEIGHTS["exposure"]        * factors.exposure_score +
            WEIGHTS["criticality"]     * factors.criticality_score +
            WEIGHTS["config_risk"]     * factors.config_risk +
            WEIGHTS["threat_activity"] * factors.threat_activity +
            WEIGHTS["cert_risk"]       * factors.cert_risk
        )
        return round(min(max(raw * 100, 0.0), 100.0), 2)

    @staticmethod
    def score_to_tier(score: float) -> RiskTier:
        if score >= 85:
            return RiskTier.CRITICAL
        elif score >= 65:
            return RiskTier.HIGH
        elif score >= 40:
            return RiskTier.MEDIUM
        elif score > 0:
            return RiskTier.LOW
        return RiskTier.INFORMATIONAL

    def score_and_tier(self, factors: RiskFactors) -> tuple[float, RiskTier]:
        score = self.compute_score(factors)
        tier = self.score_to_tier(score)
        return score, tier

    @staticmethod
    def exposure_from_ports(open_ports: list[dict]) -> float:
        """Estimate exposure from open port list."""
        if not open_ports:
            return 0.1
        high_risk_ports = {21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
                           389, 443, 445, 1433, 1521, 3306, 3389, 5432,
                           5900, 6379, 8080, 8443, 9200, 27017}
        port_nums = {int(p.get("port", 0)) for p in open_ports if p.get("port")}
        hits = len(port_nums & high_risk_ports)
        return min(hits / 5.0, 1.0)

    @staticmethod
    def cert_risk_from_grade(tls_grade: Optional[str], days_until_expiry: Optional[int]) -> float:
        grade_map = {"A+": 0.0, "A": 0.05, "B": 0.3, "C": 0.5, "D": 0.7, "F": 0.9, "T": 0.8}
        grade_risk = grade_map.get(tls_grade or "", 0.2)
        expiry_risk = 0.0
        if days_until_expiry is not None:
            if days_until_expiry <= 0:
                expiry_risk = 1.0
            elif days_until_expiry <= 7:
                expiry_risk = 0.9
            elif days_until_expiry <= 30:
                expiry_risk = 0.5
            elif days_until_expiry <= 60:
                expiry_risk = 0.2
        return max(grade_risk, expiry_risk)
