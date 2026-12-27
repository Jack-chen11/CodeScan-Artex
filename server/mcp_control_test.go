package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func mcpTestIssueWriteToken(t *testing.T, s *Server, user *db.User, name string, projectIDs []int64) string {
	t.Helper()
	rec := mcpTestRequest(t, s, user, http.MethodPost, "/api/mcp-access/tokens", map[string]any{
		"name": name, "project_ids": projectIDs, "allow_write": true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue write token for %s: status=%d body=%s", user.Username, rec.Code, rec.Body.String())
	}
	var issued struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	return issued.Token
}

// TestMCPControlTools exercises the write-scoped MCP surface against the isolated
// server test database: token capability gating, per-call permission checks,
// create_task (source_path + upload_id), get_task_status, add_task_hint,
// add_task_goal and update_finding. It uses a minimal Server without a runtime
// engine, so auto_start is disabled and engine-only actions return
// runtime_unavailable before touching runtime state.
func TestMCPControlTools(t *testing.T) {
	pg := mcpTestDB(t)
	if err := pg.SetSetting(mcpSettingEnabled, "true"); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	s := &Server{m: m, jwtKey: []byte("mcp-control-test-key")}

	marker := fmt.Sprintf("%d", time.Now().UnixNano())
	dept, err := pg.Departments().CreateDepartment("MCP 控制部 "+marker, "")
	if err != nil {
		t.Fatal(err)
	}
	dept2, err := pg.Departments().CreateDepartment("MCP 其他部 "+marker, "")
	if err != nil {
		t.Fatal(err)
	}
	owner := mcpTestUser(t, pg, "mcp_ctl_owner", false, []db.DepartmentMembership{{DepartmentID: dept.ID, Role: db.DeptRoleOwner}})
	visitor := mcpTestUser(t, pg, "mcp_ctl_visitor", false, []db.DepartmentMembership{{DepartmentID: dept.ID, Role: db.DeptRoleVisitor}})
	outsider := mcpTestUser(t, pg, "mcp_ctl_outsider", false, []db.DepartmentMembership{{DepartmentID: dept2.ID, Role: db.DeptRoleOwner}})
	admin := mcpTestUser(t, pg, "mcp_ctl_admin", true, nil)

	// Pure department visitors have no write capability, so a write token must be refused.
	if rec := mcpTestRequest(t, s, visitor, http.MethodPost, "/api/mcp-access/tokens", map[string]any{"name": "访客可写", "allow_write": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("visitor write token status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}

	readToken := mcpTestIssueToken(t, s, owner, "只读", nil)
	ownerWrite := mcpTestIssueWriteToken(t, s, owner, "可写", nil)
	adminWrite := mcpTestIssueWriteToken(t, s, admin, "管理员可写", nil)

	// tools/list: read-only token sees the seven read tools and no control tool;
	// write token sees all thirteen including the control tools.
	rt := decodeMCPTestResponse(t, mcpTestRPC(t, s, readToken, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
	if rt.Error != nil || len(rt.Result.Tools) != 7 {
		t.Fatalf("read token tools=%d err=%+v, want 7", len(rt.Result.Tools), rt.Error)
	}
	wt := decodeMCPTestResponse(t, mcpTestRPC(t, s, ownerWrite, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
	if wt.Error != nil || len(wt.Result.Tools) != 13 {
		t.Fatalf("write token tools=%d err=%+v, want 13", len(wt.Result.Tools), wt.Error)
	}
	names := map[string]map[string]any{}
	for _, tool := range wt.Result.Tools {
		names[tool["name"].(string)] = tool
	}
	for _, want := range []string{"get_task_status", "create_task", "control_task", "add_task_hint", "add_task_goal", "send_task_message", "update_finding"} {
		if names[want] == nil {
			t.Fatalf("write token tools missing %q", want)
		}
	}
	for _, tool := range wt.Result.Tools {
		name := tool["name"].(string)
		ann, _ := tool["annotations"].(map[string]any)
		if mcpToolRequiresWrite(name) && ann["readOnlyHint"] != false {
			t.Fatalf("control tool %q must not be readOnlyHint", name)
		}
	}

	// A read-only token calling a control tool is rejected with a stable code and
	// the rejection is audited.
	if code := mcpTestToolCallError(t, s, readToken, "create_task", map[string]any{"description": "x", "goal": "y", "source_path": "/tmp"}); code != "write_scope_required" {
		t.Fatalf("read token create_task error=%q, want write_scope_required", code)
	}
	var gatedAudit int
	if err := pg.QueryRow(`SELECT count(*) FROM mcp_audit_logs WHERE tool='create_task' AND success=false AND error_code='write_scope_required'`).Scan(&gatedAudit); err != nil || gatedAudit == 0 {
		t.Fatalf("write-scope denial not audited: count=%d err=%v", gatedAudit, err)
	}

	// Input validation and permission checks.
	if code := mcpTestToolCallError(t, s, ownerWrite, "create_task", map[string]any{"description": "缺源码", "goal": "g"}); code != "invalid_argument" {
		t.Fatalf("create_task without source error=%q", code)
	}
	if code := mcpTestToolCallError(t, s, ownerWrite, "create_task", map[string]any{"description": "非管理员本地路径", "goal": "g", "source_path": "/tmp"}); code != "forbidden" {
		t.Fatalf("non-admin source_path error=%q, want forbidden", code)
	}

	// Administrator creates a task from a server-local source directory.
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nfunc main(){}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "pkg", "a.go"), []byte("package pkg\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, ".git", "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, created := mcpTestToolCall(t, s, adminWrite, "create_task", map[string]any{
		"name": "本地源码审计", "description": "审计本地示例项目", "goal": "排查越权与未授权接口",
		"source_path": srcDir, "auto_start": false,
	})
	if created["created"] != true || created["started"] != false || created["status"] != "created" {
		t.Fatalf("create_task (source_path) unexpected result: %v", created)
	}
	adminTaskID := int64(created["task_id"].(float64))
	if adminTaskID <= 0 {
		t.Fatalf("create_task returned invalid task_id: %v", created["task_id"])
	}
	srcInfo := created["source"].(map[string]any)
	if int(srcInfo["file_count"].(float64)) != 2 {
		t.Fatalf("source_path file_count=%v, want 2 (.git must be skipped)", srcInfo["file_count"])
	}
	taskDir := filepath.Join(m.dir, "tasks", fmt.Sprint(adminTaskID), "source")
	if _, err := os.Stat(filepath.Join(taskDir, "main.go")); err != nil {
		t.Fatalf("task source main.go missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(taskDir, ".git")); !os.IsNotExist(err) {
		t.Fatalf("task source must not include .git, stat err=%v", err)
	}

	// source_path overlapping the platform data dir is rejected.
	if code := mcpTestToolCallError(t, s, adminWrite, "create_task", map[string]any{"description": "数据目录", "goal": "g", "source_path": m.dir, "auto_start": false}); code != "invalid_argument" {
		t.Fatalf("overlapping source_path error=%q", code)
	}
	if code := mcpTestToolCallError(t, s, adminWrite, "create_task", map[string]any{"description": "不存在", "goal": "g", "source_path": filepath.Join(srcDir, "missing"), "auto_start": false}); code != "invalid_argument" {
		t.Fatalf("missing source_path error=%q", code)
	}

	// Owner creates a task from their own staged upload (non-admin flow, department
	// auto-assignment).
	uploadID := "mcpctl" + marker
	if len(uploadID) > 64 {
		uploadID = uploadID[:64]
	}
	stageSource := filepath.Join(m.dir, uploadDirName, uploadID, "source")
	if err := os.MkdirAll(stageSource, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageSource, "app.java"), []byte("class App {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ownerID := owner.ID
	if _, err := pg.TaskUploads().CreateTaskUpload(db.NewTaskUpload{
		ID: uploadID, Filename: "demo.zip", StoredPath: "", SourcePath: stageSource,
		FileCount: 1, TotalBytes: 13, CreatedBy: &ownerID, Origin: "upload", State: db.UploadStateReady,
	}); err != nil {
		t.Fatalf("stage upload: %v", err)
	}
	// Another account cannot consume someone else's upload.
	if code := mcpTestToolCallError(t, s, mcpTestIssueWriteToken(t, s, outsider, "外部可写", nil), "create_task", map[string]any{
		"description": "盗用上传", "goal": "g", "upload_id": uploadID, "auto_start": false,
	}); code != "forbidden" {
		t.Fatalf("consuming another user's upload error=%q, want forbidden", code)
	}
	_, ownerCreated := mcpTestToolCall(t, s, ownerWrite, "create_task", map[string]any{
		"description": "负责人上传审计", "goal": "审计 Java 接口", "upload_id": uploadID, "auto_start": false,
	})
	ownerTaskID := int64(ownerCreated["task_id"].(float64))
	if ownerTaskID <= 0 {
		t.Fatalf("owner create_task failed: %v", ownerCreated)
	}
	row, err := pg.GetTask(ownerTaskID)
	if err != nil || row == nil {
		t.Fatalf("load owner task: %v", err)
	}
	if row.DepartmentID == nil || *row.DepartmentID != dept.ID || row.CreatedBy == nil || *row.CreatedBy != owner.ID {
		t.Fatalf("owner task attribution mismatch: dept=%v createdBy=%v", row.DepartmentID, row.CreatedBy)
	}
	if row.SourcePath == "" {
		t.Fatal("owner task source_path was not recorded")
	}

	// Token project allowlist remains an upper bound and blocks creating new projects.
	restrictedWrite := mcpTestIssueWriteToken(t, s, owner, "限定项目可写", []int64{ownerTaskID})
	if code := mcpTestToolCallError(t, s, restrictedWrite, "create_task", map[string]any{
		"description": "受限令牌建任务", "goal": "g", "upload_id": uploadID, "auto_start": false,
	}); code != "token_project_scope" {
		t.Fatalf("restricted token create_task error=%q, want token_project_scope", code)
	}

	// get_task_status works for both read and write tokens; outsiders see not_found.
	_, statusData := mcpTestToolCall(t, s, readToken, "get_task_status", map[string]any{"project_id": ownerTaskID})
	if statusData["runtime_loaded"] != true || statusData["status"] != "created" || statusData["has_source"] != true {
		t.Fatalf("get_task_status unexpected: %v", statusData)
	}
	if statusData["llm_ready"] != false || statusData["paused"] != false || statusData["queued"] != false {
		t.Fatalf("get_task_status runtime flags unexpected: %v", statusData)
	}
	if _, ok := statusData["recent_activity"].([]any); !ok {
		t.Fatalf("get_task_status missing recent_activity: %v", statusData)
	}
	if code := mcpTestToolCallError(t, s, mcpTestIssueWriteToken(t, s, outsider, "外部状态", nil), "get_task_status", map[string]any{"project_id": ownerTaskID}); code != "not_found" {
		t.Fatalf("outsider get_task_status error=%q, want not_found", code)
	}
	if code := mcpTestToolCallError(t, s, restrictedWrite, "get_task_status", map[string]any{"project_id": adminTaskID}); code != "not_found" {
		t.Fatalf("restricted token get_task_status on other project error=%q, want not_found", code)
	}

	// add_task_hint writes a hint node and wakes the planner.
	_, hintOut := mcpTestToolCall(t, s, ownerWrite, "add_task_hint", map[string]any{"project_id": ownerTaskID, "text": "重点审计订单接口的越权"})
	hintID := int64(hintOut["hint_id"].(float64))
	if hintID <= 0 {
		t.Fatalf("add_task_hint returned no hint_id: %v", hintOut)
	}
	var hintCount int
	if err := pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE id=$1 AND kind='hint' AND payload->>'text'=$2`, hintID, "重点审计订单接口的越权").Scan(&hintCount); err != nil || hintCount != 1 {
		t.Fatalf("hint node not persisted: count=%d err=%v", hintCount, err)
	}
	if code := mcpTestToolCallError(t, s, ownerWrite, "add_task_hint", map[string]any{"project_id": ownerTaskID, "text": ""}); code != "invalid_argument" {
		t.Fatalf("empty hint error=%q", code)
	}

	// add_task_goal writes a goal node (engine-less server: revived=false, no runtime side effects).
	_, goalOut := mcpTestToolCall(t, s, ownerWrite, "add_task_goal", map[string]any{"project_id": ownerTaskID, "text": "确认报表导出接口是否未鉴权", "vulnclass": "未授权访问"})
	goalID := int64(goalOut["goal_id"].(float64))
	if goalID <= 0 || goalOut["revived"] != false {
		t.Fatalf("add_task_goal unexpected: %v", goalOut)
	}
	var goalCount int
	if err := pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE id=$1 AND kind='goal' AND payload->>'text'=$2`, goalID, "确认报表导出接口是否未鉴权").Scan(&goalCount); err != nil || goalCount != 1 {
		t.Fatalf("goal node not persisted: count=%d err=%v", goalCount, err)
	}

	// control_task: invalid action rejected; permission checked before runtime;
	// engine-less server reports runtime_unavailable for an allowed action.
	if code := mcpTestToolCallError(t, s, ownerWrite, "control_task", map[string]any{"project_id": ownerTaskID, "action": "explode"}); code != "invalid_argument" {
		t.Fatalf("control_task invalid action error=%q", code)
	}
	if code := mcpTestToolCallError(t, s, ownerWrite, "control_task", map[string]any{"project_id": ownerTaskID, "action": "start"}); code != "runtime_unavailable" {
		t.Fatalf("control_task engine-less error=%q, want runtime_unavailable", code)
	}

	// update_finding: owner can triage findings in their project.
	fid, err := pg.AddFinding(ownerTaskID, 0, "IDOR", "订单越权", "high", "可读取他人订单", "src/Order.java:1", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, updated := mcpTestToolCall(t, s, ownerWrite, "update_finding", map[string]any{
		"project_id": ownerTaskID, "finding_id": fid, "status": "confirmed", "severity": "low",
	})
	fView := updated["finding"].(map[string]any)
	if fView["status"] != "confirmed" || fView["severity"] != "low" {
		t.Fatalf("update_finding result mismatch: %v", fView)
	}
	var gotStatus, gotSeverity string
	if err := pg.QueryRow(`SELECT status, severity FROM findings WHERE id=$1`, fid).Scan(&gotStatus, &gotSeverity); err != nil || gotStatus != "confirmed" || gotSeverity != "low" {
		t.Fatalf("finding not updated: status=%q severity=%q err=%v", gotStatus, gotSeverity, err)
	}
	if code := mcpTestToolCallError(t, s, ownerWrite, "update_finding", map[string]any{"project_id": ownerTaskID, "finding_id": fid, "status": "bogus"}); code != "invalid_argument" {
		t.Fatalf("update_finding bad status error=%q", code)
	}
	if code := mcpTestToolCallError(t, s, ownerWrite, "update_finding", map[string]any{"project_id": ownerTaskID, "finding_id": fid}); code != "invalid_argument" {
		t.Fatalf("update_finding empty patch error=%q", code)
	}
	if code := mcpTestToolCallError(t, s, ownerWrite, "update_finding", map[string]any{"project_id": adminTaskID, "finding_id": fid, "status": "fixed"}); code != "not_found" {
		t.Fatalf("update_finding cross-project error=%q, want not_found", code)
	}

	// A task created by the administrator inside the owner's department gives the
	// department owner write access purely through their department role.
	_, deptTaskCreated := mcpTestToolCall(t, s, adminWrite, "create_task", map[string]any{
		"name": "部门共享审计", "description": "管理员在部门下建立的任务", "goal": "审计公共模块",
		"source_path": srcDir, "auto_start": false, "department_id": dept.ID,
	})
	deptTaskID := int64(deptTaskCreated["task_id"].(float64))
	if deptTaskID <= 0 {
		t.Fatalf("admin department task creation failed: %v", deptTaskCreated)
	}
	if _, ok := mcpTestToolCall(t, s, ownerWrite, "add_task_hint", map[string]any{"project_id": deptTaskID, "text": "部门所有者可写提示"}); len(ok) == 0 {
		t.Fatal("department owner should be able to add hints to a department task")
	}
	deptFindingID, err := pg.AddFinding(deptTaskID, 0, "未授权访问", "导出接口未鉴权", "medium", "无需登录", "src/Export.java:1", "test", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Department role changes take effect on the very next MCP call: downgrade the
	// owner to visitor and verify write tools are refused while read still works.
	if _, err := pg.Exec(`UPDATE user_departments SET role='visitor' WHERE user_id=$1 AND department_id=$2`, owner.ID, dept.ID); err != nil {
		t.Fatal(err)
	}
	_, stillRead := mcpTestToolCall(t, s, readToken, "get_task_status", map[string]any{"project_id": deptTaskID})
	if stillRead["runtime_loaded"] != true {
		t.Fatalf("downgraded visitor should still read status: %v", stillRead)
	}
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"add_task_hint", map[string]any{"project_id": deptTaskID, "text": "x"}},
		{"add_task_goal", map[string]any{"project_id": deptTaskID, "text": "x"}},
		{"control_task", map[string]any{"project_id": deptTaskID, "action": "pause"}},
		{"send_task_message", map[string]any{"project_id": deptTaskID, "message": "hello"}},
		{"update_finding", map[string]any{"project_id": deptTaskID, "finding_id": deptFindingID, "status": "fixed"}},
	} {
		if code := mcpTestToolCallError(t, s, ownerWrite, tc.tool, tc.args); code != "forbidden" {
			t.Fatalf("%s after downgrade to visitor error=%q, want forbidden", tc.tool, code)
		}
	}
	// Administrators keep write access regardless of department membership.
	_, adminUpdated := mcpTestToolCall(t, s, adminWrite, "update_finding", map[string]any{
		"project_id": deptTaskID, "finding_id": deptFindingID, "status": "fixed",
	})
	if adminUpdated["finding"].(map[string]any)["status"] != "fixed" {
		t.Fatalf("administrator update_finding failed: %v", adminUpdated)
	}
	// Audit log recorded successful control tool calls with project id only.
	var okAudit int
	if err := pg.QueryRow(`SELECT count(*) FROM mcp_audit_logs WHERE tool='create_task' AND success=true AND project_id IS NOT NULL`).Scan(&okAudit); err != nil || okAudit == 0 {
		t.Fatalf("successful create_task audit missing: count=%d err=%v", okAudit, err)
	}
}
