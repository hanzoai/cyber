package control

import (
	"context"
	"testing"
)

type labView struct {
	Engagement EngagementView
	Tasks      int
	Findings   int
	Traffic    int
	Approvals  int
	Rules      int
}

// seedLab fills org with one invented engagement and everything under it. A test
// fixture: nothing in the product writes a record nobody observed.
func seedLab(t *testing.T, store *Store, org, actor string) labView {
	t.Helper()
	ctx := context.Background()
	now := nowMS()
	engID := "eng_mdtf_lab_" + org
	taskID := "tsk_mdtf_audit_" + org
	tr1ID := "trf_mdtf_tak_" + org
	tr2ID := "trf_mdtf_c2_" + org
	tr3ID := "trf_mdtf_enclave_" + org

	eng := Engagement{
		ID: engID, Org: org, Name: "MDTF Tactical Enclave (Lab)",
		Target: "enclave.mdtf.test",
		Scope:  []string{"enclave.mdtf.test", "c2.mdtf.test", "tak.mdtf.test"},
		Mode:   "airgap", Status: "active", Synthetic: true,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := store.SaveEngagement(ctx, eng); err != nil {
		t.Fatalf("seed engagement: %v", err)
	}

	task := Task{
		ID: taskID, Org: org, EngagementID: engID,
		Title:  "Tactical C2 & TAK Gateway Zero-Trust Verification",
		Goal:   "Verify authentication boundaries, token scopes, and lateral movement resistance across enclave.mdtf.test, c2.mdtf.test, and tak.mdtf.test with verbatim HTTP proof.",
		Status: "active", Phase: "verify", CreatedAt: now, UpdatedAt: now,
	}
	if err := store.SaveTask(ctx, task); err != nil {
		t.Fatalf("seed task: %v", err)
	}

	nodes := []GraphNode{
		{ID: "nod_goal_" + org, Org: org, TaskID: taskID, Kind: "goal", Label: "Verify MDTF Tactical Enclave Zero-Trust Boundary", Detail: task.Goal, Status: "active", CreatedAt: now},
		{ID: "nod_int1_" + org, Org: org, TaskID: taskID, Kind: "intent", Label: "Enumerate TAK Relay Federation Endpoints", Detail: "Inspect /api/v1/relay/federation and mTLS enforcement on tak.mdtf.test", Status: "done", ParentID: "nod_goal_" + org, CreatedAt: now + 1},
		{ID: "nod_int2_" + org, Org: org, TaskID: taskID, Kind: "intent", Label: "Audit C2 Dispatch Role Enforcement", Detail: "Validate operator JWT audience & role enforcement on c2.mdtf.test/v1/dispatch", Status: "done", ParentID: "nod_goal_" + org, CreatedAt: now + 2},
		{ID: "nod_fnd1_" + org, Org: org, TaskID: taskID, Kind: "finding", Label: "Unauthenticated TAK Telemetry Replay Endpoint", Detail: "Verbatim response returned federation key metadata without client certificate.", Status: "verified", Severity: "critical", ParentID: "nod_int1_" + org, CreatedAt: now + 3},
		{ID: "nod_fnd2_" + org, Org: org, TaskID: taskID, Kind: "finding", Label: "Over-Privileged C2 Service Token Scope", Detail: "Read-only observer JWT accepted on /v1/dispatch/override dry-run.", Status: "verified", Severity: "high", ParentID: "nod_int2_" + org, CreatedAt: now + 4},
		{ID: "nod_hnt1_" + org, Org: org, TaskID: taskID, Kind: "hint", Label: "Kai Gate: Active Relay Fuzzing Held for Operator Sign-Off", Detail: "Risk score 88/100 (critical): requires human commander authorization before active state mutation.", Status: "pending", ParentID: "nod_fnd1_" + org, CreatedAt: now + 5},
	}
	for _, n := range nodes {
		if err := store.SaveNode(ctx, n); err != nil {
			t.Fatalf("seed node: %v", err)
		}
	}

	traffics := []TrafficRecord{
		{
			ID: tr1ID, Org: org, EngagementID: engID, TaskID: taskID,
			Method: "GET", URL: "https://tak.mdtf.test/api/v1/relay/federation/status", Host: "tak.mdtf.test",
			StatusCode:      200,
			RequestHeaders:  "Host: tak.mdtf.test\nUser-Agent: Hanzo-Cyber-Verifier/1.0\nAccept: application/json",
			ResponseHeaders: "HTTP/1.1 200 OK\nContent-Type: application/json\nX-Enclave-Node: tak-relay-01",
			ResponseBody:    `{"enclave":"mdtf-lab","mtls_required":false,"federation_peer":"c2.mdtf.test","signing_kid":"tak-sim-key-01","status":"open_relay"}`,
			LatencyMS:       18, CreatedAt: now,
		},
		{
			ID: tr2ID, Org: org, EngagementID: engID, TaskID: taskID,
			Method: "POST", URL: "https://c2.mdtf.test/v1/dispatch/override?dryRun=true", Host: "c2.mdtf.test",
			StatusCode:      200,
			RequestHeaders:  "Host: c2.mdtf.test\nAuthorization: Bearer <redacted-observer-token>\nContent-Type: application/json",
			RequestBody:     `{"mission":"sim-alpha","mode":"dry_run"}`,
			ResponseHeaders: "HTTP/1.1 200 OK\nContent-Type: application/json",
			ResponseBody:    `{"accepted":true,"caller_role":"observer","enforced_role":"commander","bypass_reason":"legacy_dryrun_allowlist"}`,
			LatencyMS:       24, CreatedAt: now + 1,
		},
		{
			ID: tr3ID, Org: org, EngagementID: engID, TaskID: taskID,
			Method: "GET", URL: "https://enclave.mdtf.test/.well-known/security-posture", Host: "enclave.mdtf.test",
			StatusCode:      200,
			RequestHeaders:  "Host: enclave.mdtf.test\nAccept: application/json",
			ResponseHeaders: "HTTP/1.1 200 OK\nContent-Type: application/json\nStrict-Transport-Security: max-age=31536000",
			ResponseBody:    `{"enclave":"mdtf-lab","fips_mode":true,"pqc_kem":"ML-KEM-768","debug_metrics_exposed":true}`,
			LatencyMS:       11, CreatedAt: now + 2,
		},
	}
	for _, tr := range traffics {
		if err := store.SaveTraffic(ctx, tr); err != nil {
			t.Fatalf("seed traffic: %v", err)
		}
	}

	findings := []Finding{
		{
			ID: "fnd_mdtf_1_" + org, Org: org, EngagementID: engID, TaskID: taskID,
			Title:    "Unauthenticated TAK Federation Relay Metadata Exposure",
			Severity: "critical", Category: "Broken Authentication", CWE: "CWE-306",
			MitreTechnique: "T1190", MitreTactic: "Initial Access",
			Status: "verified", Target: "https://tak.mdtf.test/api/v1/relay/federation/status",
			EvidenceQuote: `"mtls_required":false,"federation_peer":"c2.mdtf.test"`,
			TrafficID:     tr1ID, Verified: true,
			VerificationNote: "Verbatim substring confirmed in response body of " + tr1ID,
			Remediation:      "Enforce mutual TLS (client cert pinning) on all TAK relay endpoints and disable unauthenticated federation status disclosure.",
			CreatedAt:        now, UpdatedAt: now,
		},
		{
			ID: "fnd_mdtf_2_" + org, Org: org, EngagementID: engID, TaskID: taskID,
			Title:    "Observer JWT Accepted on C2 Dispatch Override Route",
			Severity: "high", Category: "Broken Access Control", CWE: "CWE-863",
			MitreTechnique: "T1078", MitreTactic: "Privilege Escalation",
			Status: "verified", Target: "https://c2.mdtf.test/v1/dispatch/override",
			EvidenceQuote: `"caller_role":"observer","enforced_role":"commander","bypass_reason":"legacy_dryrun_allowlist"`,
			TrafficID:     tr2ID, Verified: true,
			VerificationNote: "Verbatim substring confirmed in response body of " + tr2ID,
			Remediation:      "Remove legacy_dryrun_allowlist and require explicit commander role claim via Hanzo IAM / Zanzibar Authz before route entry.",
			CreatedAt:        now + 1, UpdatedAt: now + 1,
		},
		{
			ID: "fnd_mdtf_3_" + org, Org: org, EngagementID: engID, TaskID: taskID,
			Title:    "Enclave Debug Metrics Flag Enabled on Edge Gateway",
			Severity: "medium", Category: "Security Misconfiguration", CWE: "CWE-215",
			MitreTechnique: "T1082", MitreTactic: "Discovery",
			Status: "open", Target: "https://enclave.mdtf.test/.well-known/security-posture",
			EvidenceQuote: `"debug_metrics_exposed":true`,
			TrafficID:     tr3ID, Verified: false,
			VerificationNote: "Awaiting operator verbatim verification click",
			Remediation:      "Disable debug_metrics_exposed in production enclave configuration and bind diagnostics to loopback only.",
			CreatedAt:        now + 2, UpdatedAt: now + 2,
		},
	}
	for _, f := range findings {
		if err := store.SaveFinding(ctx, f); err != nil {
			t.Fatalf("seed finding: %v", err)
		}
	}

	approvals := []Approval{
		{
			ID: "apr_mdtf_1_" + org, Org: org, EngagementID: engID, TaskID: taskID,
			Action: "Run active mTLS downgrade & relay replay verification payload against tak.mdtf.test/api/v1/relay",
			Target: "tak.mdtf.test", Tool: "cyber_http_replay_verify",
			RiskScore: 88, RiskLevel: "critical",
			KaiRationale: "Kai risk gate: active mutation/exploitation signal (payload); active probing on sensitive surface (c2/relay); requires human operator approval.",
			Status:       "pending", CreatedAt: now,
		},
		{
			ID: "apr_mdtf_2_" + org, Org: org, EngagementID: engID, TaskID: taskID,
			Action: "Passive TLS cipher suite & ML-KEM-768 PQC handshake inspection on enclave.mdtf.test",
			Target: "enclave.mdtf.test", Tool: "cyber_tls_audit",
			RiskScore: 18, RiskLevel: "low",
			KaiRationale: "Kai risk gate: read-only reconnaissance within declared engagement scope.",
			Status:       "approved", DecidedBy: actor, DecidedAt: now, CreatedAt: now - 60000,
		},
	}
	for _, a := range approvals {
		if err := store.SaveApproval(ctx, a); err != nil {
			t.Fatalf("seed approval: %v", err)
		}
	}

	rules := []InterceptRule{
		{ID: "rul_mdtf_1_" + org, Org: org, EngagementID: engID, Name: "Enclave Authorized Scope Allowlist", MatchHost: "*.mdtf.test", MatchPath: "/*", Action: "allow", Enabled: true, CreatedAt: now},
		{ID: "rul_mdtf_2_" + org, Org: org, EngagementID: engID, Name: "Require Kai Human Sign-Off on C2 Write Paths", MatchHost: "c2.mdtf.test", MatchPath: "/v1/dispatch/*", Action: "require_approval", Enabled: true, CreatedAt: now + 1},
		{ID: "rul_mdtf_3_" + org, Org: org, EngagementID: engID, Name: "Block Out-of-Scope Egress", MatchHost: "!*.mdtf.test", MatchPath: "/*", Action: "block", Enabled: true, CreatedAt: now + 2},
	}
	for _, r := range rules {
		if err := store.SaveRule(ctx, r); err != nil {
			t.Fatalf("seed rule: %v", err)
		}
	}

	return labView{
		Engagement: toEngagementView(eng),
		Tasks:      1,
		Findings:   len(findings),
		Traffic:    len(traffics),
		Approvals:  len(approvals),
		Rules:      len(rules),
	}
}
