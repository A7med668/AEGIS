# AEGIS v4.11.4 Visual Lineage

الإضافة:
- تحويل صفحة Lineage من Raw JSON إلى Visual Product UI.
- أقسام واضحة:
  1. Raw Evidence
     - uploaded_apk
     - intake
     - static_result
     - dynamic_result

  2. Derived Evidence
     - rule_risk
     - normalized_evidence
     - redacted_evidence
     - allowed_evidence_refs
     - risk_features
     - routing_decision
     - model_runs
     - ai_findings
     - final_assessment

  3. Finding Edges
     - finding_id
     - evidence_refs
     - MITRE mapping

  4. Evidence Quality
     - validated findings
     - dropped unsupported findings

- تم الاحتفاظ بـ Raw Lineage JSON داخل collapsible section باسم View raw lineage JSON.
