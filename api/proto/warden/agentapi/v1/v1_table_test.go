package agentapiv1_test

// v1Table is the hand-written golden table of every warden.v1 message
// (agent-api R52c rule 1, extended to warden.v1 by the M2 envelope change,
// decision 0008 as amended 2026-10-25; issue #57): the envelope
// (action-envelope §4.1, §4.2), the typed requests (typed-action-catalog
// §4.1–§4.4), PrimitiveResult and its variants (§4.8, §4.8.1), the IPC
// refusal (executor-ipc §4.3) and the executor bodies with their messages
// (executor-ipc §4.6, §4.7).
//
// Each limit is the spec's limit written as the option of the same meaning
// (agent-api §4.10.1). Readings where a spec rule needs one, recorded in
// the PR for issue #57 and listed in api/proto/warden/v1/README.md:
//
//	V1 A field that may be absent ("absent when", "present only when",
//	   "or empty") carries the bounds of its present value except a least
//	   length or value the absent zero would fail; that part stays
//	   hand-written. A pattern on such a string is made optional as a
//	   whole, as for AdminToolRecord.release_version. A proto3 optional
//	   field carries the bounds of its present value.
//	V2 "0 or a … b" carries only the greatest value; a bound that depends
//	   on the server (100 × online CPUs) or the engine stays hand-written.
//	   A signed integer whose spec range starts at 0 ("clamped to
//	   0 … 2^40 − 1", "MySQL 1 … 2^40 − 1, PostgreSQL 0") also carries
//	   min_int 0, because a negative value is outside every case.
//	V3 A repeated integer carries counts only; per-element value ranges
//	   stay hand-written. A repeated string or bytes field's min_bytes and
//	   max_bytes apply to each element (options.proto).
//	V4 required: on an enum whose UNSPECIFIED is invalid with no presence
//	   condition (typed-action-catalog §4.1 and §4.8.1, executor-ipc §4.5),
//	   and on every field a spec row marks "required" without a condition.
//	   Ruled by Nofal, PR #60, 2026-11-23: where the spec says UNSPECIFIED
//	   is invalid, the field is required and the decoder refuses it.
//	V5 max_message_bytes on the warden.v1 messages a spec gives a whole-
//	   message limit: SignedEnvelope (MAX_ENVELOPE_BYTES, 16,384),
//	   IpcRefusal (16), PrimitiveResult (MAX_RESULT_BYTES, 32,768) and
//	   ExecutorResultBody (the signed result body, 1,024).
//	V6 A field the spec gives no length beyond a whole-message limit or
//	   a referenced format carries that bound: SignedEnvelope.body
//	   max_bytes 16,384; a server_id 36; a request unit or instance 256
//	   (as LogEvent.unit_id and DbInstanceHealth.unit_id; the pattern caps
//	   it at 249); a request container 128 (the name pattern's length; a
//	   full id is 64); installed_release_version 32 with the optional
//	   SemVer pattern. Accepted by Nofal, PR #60, 2026-11-23; each derived
//	   bound names its source at the row or option set that uses it.
//	V7 max_message_bytes on a trust-document body type (KeysetBody,
//	   ReleaseKeyStatementBody, CatalogBody, ManifestBody, ReleaseBody) is the kind's
//	   limit of signing-and-updates §4.2 for the whole SignedDocument
//	   carrying that body, as on an AgentMessage member type;
//	   SignedDocument itself carries none, and its body max_bytes 262,144
//	   is the largest kind limit (V6). Issue #68.
//	V8 EnabledPlaybook.max_act_steps_per_hour carries max_uint 60, the
//	   catalog's own greatest value; "… the catalog's value" stays
//	   hand-written. Issue #68.
//
// Requests and the envelope are outside redaction.md R5's scope, so they
// carry no redact_class. The trust documents (signing-and-updates §4.1–
// §4.6) travel from the control plane to the server, so they carry none
// either.
var v1Table = msgTable{
	// action-envelope §4.1
	"SignedEnvelope": {opts: maxMsg(16384), fields: []fieldSpec{
		{1, "key_id", "bytes", exactB(32)},
		// V6: max_bytes from MAX_ENVELOPE_BYTES (16 KiB, action-envelope
		// R11, OQ3), the whole message's limit, which bounds the body too.
		{2, "body", "bytes", o(minB(1), maxB(16384))},
		{3, "signature", "bytes", exactB(64)},
	}},
	// action-envelope §4.2; created_at and expires_at from R16
	// §4.10 option 50102 (AC52): MAX_SKEW of action-envelope R16.
	"EnvelopeBody": {opts: maxSkewS(60), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		{2, "action_id", "string", o(exactB(36), pat(uuidV7))},
		{3, "target_server_id", "string", o(exactB(36), pat(uuidV4Pattern))},
		{4, "playbook_id", "string", o(maxB(63), pat(playbookID))},
		{5, "playbook_version", "string", o(maxB(32), pat(semverPattern))},
		{6, "playbook_digest", "bytes", exactB(32)},
		{7, "step_id", "string", o(maxB(63), pat(stepID))},
		{8, "params", "M:TypedRequest", req},
		{9, "policy_decision", "M:PolicyDecision", req},
		{10, "created_at", "int64", o(minI(1), maxI(1<<40-1))},
		{11, "expires_at", "int64", o(minI(1), maxI(1<<40-1))},
		// "No .." (R13 test list) stays hand-written beside the pattern.
		{12, "idempotency_key", "string", o(minB(1), maxB(128), pat(idempotencyKey))},
		{13, "envelope_counter", "uint64", o(minU(1), maxU(1<<63-1))},
	}},
	"PolicyDecision": {opts: none, fields: []fieldSpec{
		{1, "decision_id", "string", o(exactB(36), pat(uuidV4Pattern))},
		{2, "autonomy_level", "E:AutonomyLevel", req},
		{3, "policy_bundle_digest", "bytes", exactB(32)},
		{4, "approval_id", "string", o(maxB(36), pat(optUUIDv4))},
	}},

	// typed-action-catalog §4.4. "Exactly one set" is EnvelopeBody.params'
	// required option and the oneof itself.
	"TypedRequest": {oneof: "request", opts: none, fields: []fieldSpec{
		{1, "fs_usage", "M:FsUsageRequest", none},
		{2, "fs_largest_entries", "M:FsLargestEntriesRequest", none},
		{3, "service_status", "M:ServiceStatusRequest", none},
		{4, "web_config_test", "M:WebConfigTestRequest", none},
		{5, "cert_inspect", "M:CertInspectRequest", none},
		{6, "process_top", "M:ProcessTopRequest", none},
		{7, "mem_status", "M:MemStatusRequest", none},
		{8, "container_inspect", "M:ContainerInspectRequest", none},
		{9, "db_query_readonly", "M:DbQueryReadonlyRequest", none},
		{10, "db_backup_verify", "M:DbBackupVerifyRequest", none},
		{11, "service_restart", "M:ServiceRestartRequest", none},
		{12, "service_reset_failed", "M:ServiceResetFailedRequest", none},
		{13, "service_reload", "M:ServiceReloadRequest", none},
		{14, "service_start", "M:ServiceStartRequest", none},
		{15, "service_set_cpu_quota", "M:ServiceSetCpuQuotaRequest", none},
		{16, "process_signal", "M:ProcessSignalRequest", none},
		{17, "file_delete_by_age", "M:FileDeleteByAgeRequest", none},
		{18, "journal_vacuum", "M:JournalVacuumRequest", none},
		{19, "pkg_cache_clean", "M:PkgCacheCleanRequest", none},
		{21, "container_restart", "M:ContainerRestartRequest", none},
		{22, "db_terminate_session", "M:DbTerminateSessionRequest", none},
	}},
	"FsUsageRequest": {opts: none, fields: []fieldSpec{
		{1, "mount_path", "string", absPath},
	}},
	"FsLargestEntriesRequest": {opts: none, fields: []fieldSpec{
		{1, "path", "string", absPath},
		{2, "max_depth", "uint32", o(minU(1), maxU(4))},
		{3, "top_n", "uint32", o(minU(1), maxU(50))},
		{4, "min_size_bytes", "uint64", maxU(1 << 50)},
		{5, "modified_within_seconds", "uint32", maxU(31536000)},
	}},
	"ServiceStatusRequest": unitRequest(),
	"WebConfigTestRequest": {opts: none, fields: []fieldSpec{
		{1, "server", "E:WebServer", req},
	}},
	"CertInspectRequest": {opts: none, fields: []fieldSpec{
		{1, "path", "string", absPath},
	}},
	"ProcessTopRequest": {opts: none, fields: []fieldSpec{
		{1, "order_by", "E:ProcessOrder", req},
		{2, "top_n", "uint32", o(minU(1), maxU(50))},
		{3, "sample_ms", "uint32", o(minU(200), maxU(5000))},
	}},
	"MemStatusRequest": {opts: none},
	"ContainerInspectRequest": {opts: none, fields: []fieldSpec{
		{1, "container", "string", containerRef},
	}},
	"DbQueryReadonlyRequest": {opts: none, fields: []fieldSpec{
		{1, "engine", "E:Engine", req},
		{2, "instance", "string", unitRef},
		{3, "query", "E:DbQuery", req},
		// Only for list queries, ignored otherwise (V1).
		{4, "limit", "uint32", maxU(100)},
	}},
	"DbBackupVerifyRequest": {opts: none, fields: []fieldSpec{
		{1, "engine", "E:Engine", req},
		{2, "instance", "string", unitRef},
		{3, "backup_location_id", "uint32", o(minU(1), maxU(16))},
		{4, "max_age_hours", "uint32", o(minU(1), maxU(720))},
		{5, "min_size_bytes", "uint64", o(minU(1), maxU(1<<50))},
	}},
	"ServiceRestartRequest":     unitRequest(),
	"ServiceResetFailedRequest": unitRequest(),
	"ServiceReloadRequest":      unitRequest(),
	"ServiceStartRequest":       unitRequest(),
	"ServiceSetCpuQuotaRequest": {opts: none, fields: []fieldSpec{
		{1, "unit", "string", unitRef},
		// 10 … 100 × online CPUs, or 0: server-dependent (V2).
		{2, "cpu_quota_percent", "uint32", none},
		{3, "pid", "uint32", maxU(4194304)},
		{4, "start_time_ticks", "uint64", maxU(1 << 62)},
	}},
	"ProcessSignalRequest": {opts: none, fields: []fieldSpec{
		{1, "pid", "uint32", o(minU(2), maxU(4194304))},
		{2, "start_time_ticks", "uint64", o(minU(1), maxU(1<<62))},
		{3, "signal", "E:Signal", req},
	}},
	"FileDeleteByAgeRequest": {opts: none, fields: []fieldSpec{
		{1, "root", "E:FileDeleteRoot", req},
		{2, "min_age_days", "uint32", o(minU(7), maxU(365))},
		{3, "max_files", "uint32", o(minU(1), maxU(10000))},
		{4, "max_bytes", "uint64", o(minU(1), maxU(1<<44))},
		{5, "dry_run", "bool", none},
	}},
	"JournalVacuumRequest": {opts: none, fields: []fieldSpec{
		{1, "keep_days", "uint32", o(minU(7), maxU(365))},
	}},
	"PkgCacheCleanRequest": {opts: none},
	"ContainerRestartRequest": {opts: none, fields: []fieldSpec{
		{1, "container", "string", containerRef},
		{2, "stop_timeout_seconds", "uint32", o(minU(1), maxU(120))},
	}},
	"DbTerminateSessionRequest": {opts: none, fields: []fieldSpec{
		{1, "engine", "E:Engine", req},
		{2, "instance", "string", unitRef},
		// Per-engine id ranges and "no duplicates" stay hand-written (V3).
		{3, "session_ids", "repeated uint64", o(minC(1), maxC(20))},
		{4, "session_started_at", "repeated int64", maxC(20)},
		// MySQL/MariaDB 1 … 2^40 − 1, PostgreSQL 0 (V2).
		{5, "server_started_at", "int64", o(minI(0), maxI(1<<40-1))},
		// MySQL/MariaDB one per id, PostgreSQL none (V3).
		{6, "session_owner_digests", "repeated bytes", o(maxC(20), exactB(32))},
		{7, "min_idle_seconds", "uint32", o(minU(60), maxU(86400))},
	}},

	// typed-action-catalog §4.8
	"PrimitiveResult": {opts: maxMsg(32768), fields: []fieldSpec{
		{1, "status", "E:PrimitiveStatus", req},
		{2, "error_code", "E:PrimitiveErrorCode", none},
		{3, "exit_status", "optional int32", none},
		{4, "output_truncated", "bool", none},
		{5, "started_at", "int64", none},
		{6, "finished_at", "int64", none},
		{7, "result", "M:TypedResult", none},
	}},
	"TypedResult": {oneof: "result", opts: none, fields: []fieldSpec{
		{1, "fs_usage", "M:FsUsageResult", none},
		{2, "fs_largest_entries", "M:FsLargestEntriesResult", none},
		{3, "service_status", "M:ServiceStatusResult", none},
		{4, "web_config_test", "M:WebConfigTestResult", none},
		{5, "cert_inspect", "M:CertInspectResult", none},
		{6, "process_top", "M:ProcessTopResult", none},
		{7, "mem_status", "M:MemStatusResult", none},
		{8, "container_inspect", "M:ContainerInspectResult", none},
		{9, "db_query_readonly", "M:DbQueryReadonlyResult", none},
		{10, "db_backup_verify", "M:DbBackupVerifyResult", none},
		{11, "service_restart", "M:ServiceRestartResult", none},
		{12, "service_reset_failed", "M:ServiceResetFailedResult", none},
		{13, "service_reload", "M:ServiceReloadResult", none},
		{14, "service_start", "M:ServiceStartResult", none},
		{15, "service_set_cpu_quota", "M:ServiceSetCpuQuotaResult", none},
		{16, "process_signal", "M:ProcessSignalResult", none},
		{17, "file_delete_by_age", "M:FileDeleteByAgeResult", none},
		{18, "journal_vacuum", "M:JournalVacuumResult", none},
		{19, "pkg_cache_clean", "M:PkgCacheCleanResult", none},
		{21, "container_restart", "M:ContainerRestartResult", none},
		{22, "db_terminate_session", "M:DbTerminateSessionResult", none},
	}},

	// typed-action-catalog §4.8.1
	"FsUsageResult": {opts: none, fields: []fieldSpec{
		{1, "fs_type", "string", o(minB(1), maxB(32), rc(clsTName))},
		{2, "total_bytes", "uint64", none},
		{3, "used_bytes", "uint64", none},
		{4, "available_bytes", "uint64", none},
		{5, "inodes_total", "uint64", none},
		{6, "inodes_used", "uint64", none},
		{7, "read_only", "bool", none},
	}},
	"FsLargestEntriesResult": {opts: none, fields: []fieldSpec{
		{1, "entries", "repeated M:FsLargestEntry", maxC(50)},
		{2, "entries_scanned", "uint64", none},
		{3, "truncated", "bool", none},
	}},
	"FsLargestEntry": {opts: none, fields: []fieldSpec{
		{1, "path", "string", o(minB(1), maxB(4095), rc(clsTPath))},
		{2, "kind", "E:FsEntryKind", req},
		{3, "size_bytes", "uint64", none},
		{4, "modified_at", "int64", o(minI(0), maxI(1<<40-1))},
	}},
	"ServiceStatusResult": {opts: none, fields: []fieldSpec{
		{1, "load_state", "E:UnitLoadState", req},
		{2, "active_state", "E:UnitActiveState", req},
		{3, "sub_state", "E:ServiceSubState", req},
		{4, "result", "E:ServiceRunResult", req},
		{5, "n_restarts", "uint32", none},
		{6, "exec_main_status", "int32", none},
		{7, "exec_main_pid", "uint32", none},
		{8, "active_enter_timestamp_monotonic", "uint64", none},
		{9, "can_reload", "bool", none},
		{10, "cpu_quota_per_sec_usec", "uint64", none},
	}},
	"WebConfigTestResult": {opts: none, fields: []fieldSpec{
		{1, "ok", "bool", none},
		{2, "messages", "repeated string", o(maxC(20), minB(1), maxB(512), rc(clsTText))},
		{3, "truncated", "bool", none},
	}},
	"CertInspectResult": {opts: none, fields: []fieldSpec{
		{1, "certificates", "repeated M:CertificateInfo", maxC(10)},
		{2, "truncated", "bool", none},
	}},
	"CertificateInfo": {opts: none, fields: []fieldSpec{
		{1, "subject_cn", "string", o(maxB(255), rc(clsTName))},
		{2, "dns_names", "repeated string", o(maxC(50), minB(1), maxB(255), rc(clsTName))},
		{3, "issuer_cn", "string", o(maxB(255), rc(clsTName))},
		{4, "not_before", "int64", none},
		{5, "not_after", "int64", none},
		{6, "serial_hex", "string", o(minB(1), maxB(64), pat(lowerHex), rc(clsTName))},
		// A fixed-size digest: X (redaction.md §4.1, "every field not
		// listed").
		{7, "sha256_fingerprint", "bytes", o(exactB(32), rc(clsX))},
	}},
	"ProcessTopResult": {opts: none, fields: []fieldSpec{
		{1, "processes", "repeated M:ProcessInfo", maxC(50)},
	}},
	"ProcessInfo": {opts: none, fields: []fieldSpec{
		{1, "pid", "uint32", none},
		{2, "start_time_ticks", "uint64", none},
		{3, "comm", "string", o(maxB(15), rc(clsTName))},
		{4, "uid", "uint32", none},
		{5, "unit", "string", o(maxB(256), rc(clsTName))},
		{6, "cpu_percent", "uint32", none},
		{7, "rss_bytes", "uint64", none},
		{8, "state", "E:ProcessState", req},
	}},
	"MemStatusResult": {opts: none, fields: []fieldSpec{
		{1, "total_bytes", "uint64", none},
		{2, "available_bytes", "uint64", none},
		{3, "swap_total_bytes", "uint64", none},
		{4, "swap_free_bytes", "uint64", none},
		{5, "psi_some_avg10", "optional uint32", maxU(10000)},
		{6, "psi_full_avg10", "optional uint32", maxU(10000)},
		{7, "oom_kills_since_boot", "uint64", none},
	}},
	"ContainerInspectResult": {opts: none, fields: []fieldSpec{
		{1, "id", "string", o(exactB(64), pat(containerID), rc(clsTName))},
		{2, "name", "string", o(maxB(128), pat(containerName), rc(clsTName))},
		{3, "state", "E:ContainerState", req},
		{4, "health", "E:ContainerHealth", req},
		{5, "restart_count", "uint32", none},
		{6, "exit_code", "int32", none},
		{7, "started_at", "int64", none},
		{8, "finished_at", "int64", none},
		{9, "failing_streak", "uint32", none},
	}},
	"DbQueryReadonlyResult": {opts: none, fields: []fieldSpec{
		{1, "data", "M:DbQueryData", req},
		{2, "truncated", "bool", none},
	}},
	// Member numbers equal the request's DbQuery values (ruling (a)).
	"DbQueryData": {oneof: "query", opts: none, fields: []fieldSpec{
		{1, "server_status", "M:DbServerStatus", none},
		{2, "connections_summary", "M:DbConnectionsSummary", none},
		{3, "sessions_top_idle", "M:DbSessionsTopIdle", none},
		{4, "replication_status", "M:DbReplicationStatus", none},
		{5, "replset_status", "M:DbReplsetStatus", none},
	}},
	"DbServerStatus": {opts: none, fields: []fieldSpec{
		{1, "version", "string", o(minB(1), maxB(64), rc(clsTName))},
		{2, "uptime_seconds", "uint64", none},
		{3, "read_only", "bool", none},
	}},
	"DbConnectionsSummary": {opts: none, fields: []fieldSpec{
		{1, "max_connections", "uint32", none},
		{2, "current", "uint32", none},
		{3, "active", "uint32", none},
		{4, "idle", "uint32", none},
		{5, "idle_in_transaction", "uint32", none},
		{6, "reserved_superuser", "uint32", none},
	}},
	"DbSessionsTopIdle": {opts: none, fields: []fieldSpec{
		{1, "sessions", "repeated M:DbSession", maxC(100)},
		{2, "server_started_at", "int64", none},
	}},
	"DbSession": {opts: none, fields: []fieldSpec{
		{1, "session_id", "uint64", none},
		{2, "session_started_at", "int64", none},
		{3, "owner_digest", "bytes", o(maxB(32), rc(clsX))},
		{4, "user", "string", o(maxB(64), rc(clsTName))},
		{5, "database", "string", o(maxB(64), rc(clsTName))},
		{6, "client_kind", "E:DbClientKind", req},
		{7, "state", "E:DbSessionState", req},
		{8, "idle_seconds", "uint64", none},
		{9, "transaction_age_seconds", "uint64", none},
	}},
	"DbReplicationStatus": {opts: none, fields: []fieldSpec{
		{1, "role", "E:DbReplicationRole", req},
		{2, "lag_seconds", "optional uint64", none},
	}},
	"DbReplsetStatus": {opts: none, fields: []fieldSpec{
		{1, "members", "repeated M:DbReplsetMember", maxC(50)},
	}},
	"DbReplsetMember": {opts: none, fields: []fieldSpec{
		{1, "name", "string", o(minB(1), maxB(255), rc(clsTName))},
		{2, "state", "E:DbMemberState", req},
		{3, "health", "bool", none},
		{4, "optime_lag_seconds", "optional uint64", none},
		{5, "is_self", "bool", none},
	}},
	"DbBackupVerifyResult": {opts: none, fields: []fieldSpec{
		{1, "found", "bool", none},
		{2, "newest_name", "string", o(maxB(255), rc(clsTName))},
		{3, "age_seconds", "uint64", none},
		{4, "size_bytes", "uint64", none},
		{5, "format", "E:BackupFormat", none},
		{6, "format_ok", "bool", none},
		{7, "checks_failed", "repeated E:BackupCheck", o(maxC(4), sorted)},
	}},
	"ServiceRestartResult":     beforeAfter("M:ServiceStatusResult"),
	"ServiceResetFailedResult": beforeAfter("M:ServiceStatusResult"),
	"ServiceReloadResult":      beforeAfter("M:ServiceStatusResult"),
	"ServiceStartResult":       beforeAfter("M:ServiceStatusResult"),
	"ServiceSetCpuQuotaResult": {opts: none, fields: []fieldSpec{
		{1, "previous_cpu_quota_percent", "uint32", none},
		{2, "new_cpu_quota_percent", "uint32", none},
	}},
	"ProcessSignalResult": {opts: none, fields: []fieldSpec{
		{1, "delivered", "bool", none},
		{2, "exited_within_wait", "bool", none},
	}},
	"FileDeleteByAgeResult": {opts: none, fields: []fieldSpec{
		{1, "files_deleted", "uint32", none},
		{2, "bytes_freed", "uint64", none},
		{3, "oldest_age_days", "uint32", none},
		{4, "newest_age_days", "uint32", none},
		{5, "stopped_by_limit", "bool", none},
	}},
	"JournalVacuumResult":    beforeAfterBytes(),
	"PkgCacheCleanResult":    beforeAfterBytes(),
	"ContainerRestartResult": beforeAfter("M:ContainerInspectResult"),
	"DbTerminateSessionResult": {opts: none, fields: []fieldSpec{
		{1, "sessions", "repeated M:DbSessionOutcome", o(minC(1), maxC(20))},
	}},
	"DbSessionOutcome": {opts: none, fields: []fieldSpec{
		{1, "session_id", "uint64", none},
		{2, "outcome", "E:DbTerminateOutcome", req},
	}},

	// executor-ipc §4.3
	"IpcRefusal": {opts: maxMsg(16), fields: []fieldSpec{
		{1, "code", "E:IpcRefusalCode", req},
	}},
	// executor-ipc §4.5 (issue #76): exactly one of the two is present
	// (hand-written). V5: max_message_bytes is MAX_REPLY_BYTES (49,152).
	// V6: unsigned_body is the status body, under the 28,672-byte carrier
	// limit (§4.7), or the trust-result body, under MAX_REPLY_BYTES.
	"StatusReply": {opts: maxMsg(49152), fields: []fieldSpec{
		{1, "signed", "M:SignedDocument", none},
		{2, "unsigned_body", "bytes", maxB(28672)},
	}},
	"TrustInstallReply": {opts: maxMsg(49152), fields: []fieldSpec{
		{1, "signed", "M:SignedDocument", none},
		{2, "unsigned_body", "bytes", maxB(49152)},
	}},
	// executor-ipc §4.5 (issue #77): the signed result, and the typed
	// result unsigned beside it (R33).
	"ExecuteReply": {opts: maxMsg(49152), fields: []fieldSpec{
		{1, "signed_result", "M:SignedDocument", req},
		{2, "primitive_result", "M:PrimitiveResult", none},
	}},

	// executor-ipc §4.6.1
	"ExecutorResultBody": {opts: maxMsg(1024), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		// V6: 36 bytes, the canonical UUID form of the server-ID file
		// (agent-identity §4.1).
		{2, "server_id", "string", o(maxB(36), pat(optUUIDv4), rc(clsX))},
		{3, "envelope_sha256", "bytes", o(maxB(32), rc(clsX))},
		{4, "received_length", "uint32", none},
		{5, "body_sha256", "bytes", o(maxB(32), rc(clsX))},
		{6, "action_id", "string", o(maxB(36), pat(optUUIDv7), rc(clsX))},
		{7, "outcome", "E:ExecutorOutcome", req},
		{8, "rejection_code", "E:EnvelopeRejectionCode", none},
		{9, "primitive_status", "E:PrimitiveStatus", none},
		{10, "primitive_error_code", "E:PrimitiveErrorCode", none},
		{11, "exit_status", "optional int32", none},
		{12, "output_truncated", "bool", none},
		{13, "stored_state", "E:StoredState", none},
		{14, "stored_primitive_status", "E:PrimitiveStatus", none},
		{15, "stored_primitive_error_code", "E:PrimitiveErrorCode", none},
		{16, "received_at", "int64", req},
		{17, "started_at", "int64", none},
		{18, "finished_at", "int64", none},
		{19, "signed_at", "int64", req},
		{20, "stored_action_id", "optional string", o(exactB(36), pat(uuidV7), rc(clsX))},
		{21, "result_sequence", "uint64", none},
		{22, "boot_id", "bytes", o(exactB(16), req, rc(clsX))},
	}},

	// executor-ipc §4.6.2
	"TrustInstallResultBody": {opts: none, fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		// V6: 36 bytes, the canonical UUID form of the server-ID file
		// (agent-identity §4.1).
		{2, "server_id", "string", o(maxB(36), pat(optUUIDv4), rc(clsX))},
		{3, "kind", "E:TrustKind", req},
		{4, "document_sha256", "bytes", o(maxB(32), rc(clsX))},
		{5, "received_length", "optional uint32", none},
		{6, "result", "E:TrustInstallResult", req},
		{7, "minimum_sequence", "optional uint64", none},
		{8, "document_sequence", "optional uint64", none},
		{9, "installed", "repeated M:InstalledDocument", o(maxC(3), sortedBy("kind"))},
		{10, "controlplane_ca_sha256", "repeated bytes", o(maxC(2), exactB(32), sorted, rc(clsX))},
		{11, "received_at", "int64", req},
		{12, "signed_at", "int64", req},
		{13, "result_sequence", "uint64", none},
		{14, "boot_id", "bytes", o(exactB(16), req, rc(clsX))},
	}},
	"InstalledDocument": {opts: none, fields: []fieldSpec{
		{1, "kind", "E:TrustKind", req},
		{2, "sequence_state", "E:SequenceState", req},
		{3, "sequence", "uint64", maxU(1<<63 - 1)},
		{4, "hash_state", "E:HashState", req},
		{5, "hash", "bytes", o(maxB(32), rc(clsX))},
		{6, "installed_matches", "bool", none},
	}},

	// executor-ipc §4.7; fields 31 and 32 are the M2 envelope change
	// (agent-api R52a).
	"ExecutorStatusBody": {opts: none, fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		// V6: 36 bytes, the canonical UUID form of the server-ID file
		// (agent-identity §4.1).
		{2, "server_id", "string", o(maxB(36), pat(optUUIDv4), rc(clsX))},
		{3, "challenge", "bytes", o(maxB(32), rc(clsX))},
		{4, "executor_time", "int64", none},
		{5, "binary_version", "string", o(maxB(32), pat(semverPattern), rc(clsX))},
		// V6: 32 bytes and the optional SemVer pattern, as binary_version
		// (field 5) and AdminToolRecord.release_version (agent-api
		// §4.10.1), the same release-version format.
		{6, "installed_release_version", "string", o(maxB(32), pat(semverOrEmptyPattern), rc(clsNPatterned))},
		{7, "installed_release_sequence", "uint64", none},
		{8, "conditions", "repeated E:HealthCondition", o(maxC(32), sorted)},
		{9, "healthy", "bool", none},
		{10, "trust_state", "E:TrustState", req},
		{11, "installed", "repeated M:InstalledDocument", o(maxC(3), sortedBy("kind"))},
		{12, "keyset_signed_bytes", "bytes", o(maxB(4096), rc(clsS))},
		{13, "recovery_pending", "bool", none},
		{14, "recovery_id", "bytes", o(maxB(24), rc(clsX))},
		{15, "recovery_time", "int64", none},
		{16, "recovery_floor", "optional int64", none},
		{17, "frozen", "repeated M:FrozenPlaybook", o(maxC(64), sortedBy("playbook_id"))},
		{18, "controlplane_ca_sha256", "repeated bytes", o(maxC(2), exactB(32), sorted, rc(clsX))},
		{19, "root_key_fingerprint", "bytes", o(exactB(32), req, rc(clsX))},
		{20, "result_public_key", "bytes", o(maxB(32), rc(clsX))},
		{21, "feature_level", "M:FeatureLevel", req},
		{22, "database_unavailable_reason", "E:DatabaseUnavailableReason", none},
		{23, "db_instances", "repeated M:DbInstanceHealth", o(maxC(32), sortedBy("unit_id"))},
		{24, "db_conditions_since_start", "bool", none},
		{25, "store_records", "uint32", none},
		{26, "store_unreadable_records", "uint32", none},
		{27, "busy", "bool", none},
		{28, "db_instances_truncated", "bool", none},
		{29, "started_at", "int64", none},
		{30, "result_sequence", "uint64", none},
		// "As §4.6.1 field 22": exactly 16 and required (R36a).
		{31, "boot_id", "bytes", o(exactB(16), req, rc(clsX))},
		// Absent (0) when none is recorded (V1).
		{32, "highest_envelope_counter", "uint64", maxU(1<<63 - 1)},
	}},
	"FrozenPlaybook": {opts: none, fields: []fieldSpec{
		{1, "playbook_id", "string", o(maxB(63), pat(playbookID), rc(clsX))},
		{2, "frozen_at", "int64", none},
	}},
	"FeatureLevel": {opts: none, fields: []fieldSpec{
		{1, "cgroup_version", "E:CgroupVersion", req},
		{2, "helper_launch", "E:HelperLaunchMethod", req},
		{3, "helper_cleanup", "E:HelperCleanupMethod", req},
		{4, "process_identity", "E:ProcessIdentityMethod", req},
	}},
	"DbInstanceHealth": {opts: none, fields: []fieldSpec{
		{1, "unit_id", "string", o(maxB(256), pat(unitPattern), rc(clsNPatterned))},
		{2, "engine", "E:Engine", req},
		{3, "conditions", "repeated E:DbCondition", o(minC(1), maxC(6), sorted)},
		{4, "unchecked_databases", "uint32", maxU(64)},
		{5, "skipped_databases", "uint32", maxU(64)},
	}},

	// signing-and-updates §4.1. No max_message_bytes: the limit depends
	// on the kind and sits on the body type (V7).
	"SignedDocument": {opts: none, fields: []fieldSpec{
		{1, "key_id", "bytes", exactB(32)},
		// V6, V7: the largest kind limit, MAX_CATALOG_BYTES (§4.2).
		{2, "body", "bytes", o(minB(1), maxB(262144))},
		// Ed25519 exactly 64, ECDSA DER 8 … 72: the option holds the
		// union; the per-kind length stays hand-written.
		{3, "signature", "bytes", o(minB(8), maxB(72))},
	}},

	// signing-and-updates §4.3a; MAX_STATEMENT_BYTES (§4.2, V7).
	"ReleaseKeyStatementBody": {opts: maxMsg(4096), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		{2, "sequence", "uint64", docSequence},
		{3, "issued_at", "int64", docTime},
		// §4.3: a release public key is exactly 91 bytes of DER;
		// "distinct" stays hand-written.
		{4, "release_keys", "repeated bytes", o(minC(1), maxC(2), exactB(91), sorted)},
	}},

	// signing-and-updates §4.4; MAX_KEYSET_BYTES (§4.2, V7).
	"KeysetBody": {opts: maxMsg(4096), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		{2, "sequence", "uint64", docSequence},
		{3, "signed_at", "int64", docTime},
		// "1 or 2 per role" stays hand-written.
		{4, "keys", "repeated M:KeyEntry", o(minC(2), maxC(4), sortedBy("public_key"))},
		{5, "controlplane_cas", "repeated M:CaEntry", o(minC(1), maxC(2), sortedBy("fingerprint"))},
		{6, "release_keys", "repeated bytes", o(minC(1), maxC(2), exactB(91), sorted)},
		// 0 … 2: a lower bound of 0 gets no min_count.
		{7, "audit_checkpoint_keys", "repeated M:CheckpointKeyEntry", o(maxC(2), sortedBy("fingerprint"))},
	}},
	"KeyEntry": {opts: none, fields: []fieldSpec{
		{1, "role", "E:KeyRole", req},
		{2, "public_key", "bytes", exactB(32)},
		// R13 and MAX_KEY_VALIDITY stay hand-written.
		{3, "not_before", "int64", docTime},
		{4, "not_after", "int64", docTime},
	}},
	"CaEntry":            validityEntry(),
	"CheckpointKeyEntry": validityEntry(),

	// signing-and-updates §4.5; MAX_CATALOG_BYTES (§4.2, V7).
	"CatalogBody": {opts: maxMsg(262144), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		{2, "sequence", "uint64", docSequence},
		{3, "published_at", "int64", docTime},
		{4, "entries", "repeated M:CatalogEntry", o(maxC(64), sortedBy("playbook_id"))},
	}},
	"CatalogEntry": {opts: none, fields: []fieldSpec{
		{1, "playbook_id", "string", o(maxB(63), pat(playbookID))},
		{2, "version", "string", o(maxB(32), pat(semverPattern))},
		{3, "digest", "bytes", exactB(32)},
		{4, "steps", "repeated M:CatalogStep", o(minC(1), maxC(32), sortedBy("step_id"))},
		// R24 (not L3 with an IMPOSSIBLE step) stays hand-written.
		{5, "max_risk", "E:Risk", req},
		{6, "autonomy_ceiling", "E:AutonomyLevel", req},
		// Absent: 3 (action-envelope R40); present: 1 … 60 (V1).
		{7, "max_act_steps_per_hour", "optional uint32", o(minU(1), maxU(60))},
		// "ALL only alone" (typed-action-catalog R6a) stays hand-written.
		{8, "unit_categories", "repeated E:UnitCategory", o(maxC(3), sorted)},
		// V6: 256, as unitRef; "only on tls-cert-expiring" stays
		// hand-written.
		{9, "renewal_units", "repeated string", o(maxC(4), maxB(256), pat(unitPattern), sorted)},
	}},
	"CatalogStep": {opts: none, fields: []fieldSpec{
		{1, "step_id", "string", o(maxB(63), pat(stepID))},
		// "All of one class and one rollback kind" (R24) stays
		// hand-written; 20 is reserved in the enum.
		{2, "allowed_primitives", "repeated E:Primitive", o(minC(1), maxC(8), sorted)},
		{3, "rollback_kind", "E:RollbackKind", req},
	}},

	// signing-and-updates §4.6; MAX_MANIFEST_BYTES (§4.2, V7).
	"ManifestBody": {opts: maxMsg(32768), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		// "Must equal the local server-ID file" stays hand-written.
		{2, "server_id", "string", o(exactB(36), pat(uuidV4Pattern))},
		{3, "sequence", "uint64", docSequence},
		// "≤ now + MAX_SKEW" stays hand-written.
		{4, "issued_at", "int64", docTime},
		// "Empty or exactly 24" (V1): only the greatest length.
		{5, "post_recovery", "bytes", maxB(24)},
		{6, "playbooks", "repeated M:EnabledPlaybook", o(maxC(64), sortedBy("playbook_id"))},
		{7, "unfreeze", "repeated string", o(maxC(64), maxB(63), pat(playbookID), sorted)},
		// V6: 256 per unit, as unitRef.
		{8, "backup_units", "repeated string", o(maxC(8), maxB(256), pat(unitPattern), sorted)},
		{9, "admin_listed_units", "repeated string", o(maxC(32), maxB(256), pat(unitPattern), sorted)},
	}},
	"EnabledPlaybook": {opts: none, fields: []fieldSpec{
		{1, "playbook_id", "string", o(maxB(63), pat(playbookID))},
		{2, "autonomy_ceiling", "E:AutonomyLevel", req},
		// V8.
		{3, "max_act_steps_per_hour", "optional uint32", o(minU(1), maxU(60))},
	}},

	// signing-and-updates §4.7; MAX_RELEASE_BYTES (§4.2, V7)
	"ReleaseBody": {opts: maxMsg(16384), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		// "Exactly warden-agent": the length and the pattern together.
		{2, "product", "string", o(exactB(12), pat(`^warden-agent$`))},
		{3, "version", "string", o(maxB(32), pat(semverPattern))},
		{4, "release_sequence", "uint64", docSequence},
		// "Informational": range only.
		{5, "released_at", "int64", docTime},
		// No sorted_by: the sort key is the pair (component, arch), which
		// sorted_by cannot express; it and "one per pair" stay
		// hand-written.
		{6, "artifacts", "repeated M:Artifact", o(minC(1), maxC(16))},
	}},
	"Artifact": {opts: none, fields: []fieldSpec{
		{1, "component", "E:ArtifactComponent", req},
		{2, "arch", "E:ArtifactArch", req},
		{3, "sha256", "bytes", exactB(32)},
		// 1 … 64 MiB.
		{4, "size", "uint64", o(minU(1), maxU(67108864))},
	}},
	// action-envelope §4.4a (issue #87): the executor's local trust-state
	// file. V5: max_message_bytes is MAX_TRUST_STATE_BYTES (16 KiB). V1:
	// recovery_id, recovery_time, sequence, hash and recovery_floor are
	// "present only when"; their least lengths and values stay
	// hand-written, and the int64 fields carry no option. Local root-only
	// state the agent never reads, so no redact_class.
	"TrustStateFile": {opts: maxMsg(16384), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		{2, "keyset", "M:TrustRecord", req},
		{3, "catalog", "M:TrustRecord", req},
		{4, "manifest", "M:TrustRecord", req},
		{5, "recovery_state", "E:RecoveryState", req},
		// R37: exactly 24 when present.
		{6, "recovery_id", "bytes", maxB(24)},
		{7, "recovery_time", "int64", none},
		{8, "floor_state", "E:FloorState", req},
		{9, "recovery_floor", "int64", none},
		{10, "frozen", "repeated M:FrozenPlaybook", o(maxC(64), sortedBy("playbook_id"))},
		{11, "unfrozen", "repeated M:UnfrozenPlaybook", o(maxC(64), sortedBy("playbook_id"))},
	}},
	"TrustRecord": {opts: none, fields: []fieldSpec{
		{1, "sequence_state", "E:SequenceState", req},
		// V1: 1 … 2^63 − 1 when RECORDED, absent otherwise.
		{2, "sequence", "uint64", maxU(1<<63 - 1)},
		{3, "hash_state", "E:HashState", req},
		// V1: exactly 32 (SHA-256) when KNOWN, absent otherwise.
		{4, "hash", "bytes", maxB(32)},
	}},
	"UnfrozenPlaybook": {opts: none, fields: []fieldSpec{
		{1, "playbook_id", "string", o(maxB(63), pat(playbookID))},
		{2, "unfrozen_at", "int64", o(minI(1), maxI(1<<63-1))},
	}},
	// action-envelope §4.4.1 (issue #92): the executor store records.
	// V5: max_message_bytes is MAX_ACTION_RECORD_BYTES,
	// MAX_KEY_RECORD_BYTES and MAX_WATERMARK_BYTES. V4: every enum whose
	// UNSPECIFIED is invalid with no presence condition is required. V1:
	// primitive_status, primitive_error_code and the watermark values are
	// "absent exactly when"; their least values and the combinations stay
	// hand-written (OQ39 too). Local root-only state the agent never
	// reads, so no redact_class.
	"ActionRecord": {opts: maxMsg(512), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		{2, "idempotency_key_sha256", "bytes", exactB(32)},
		{3, "body_sha256", "bytes", exactB(32)},
		// The envelope's expires_at, §4.2 limits (R16), as EnvelopeBody.
		{4, "expires_at", "int64", o(minI(1), maxI(1<<40-1))},
		{5, "state", "E:StoredState", req},
		{6, "playbook_id", "string", o(maxB(63), pat(playbookID))},
		{7, "primitive_class", "E:PrimitiveClass", req},
		{8, "recorded_at", "int64", o(minI(1), maxI(1<<63-1))},
	}},
	"KeyRecord": {opts: maxMsg(512), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		{2, "action_id", "string", o(exactB(36), pat(uuidV7))},
		{3, "body_sha256", "bytes", exactB(32)},
		{4, "expires_at", "int64", o(minI(1), maxI(1<<40-1))},
		{5, "state", "E:StoredState", req},
		{6, "primitive_status", "E:PrimitiveStatus", none},
		{7, "primitive_error_code", "E:PrimitiveErrorCode", none},
	}},
	"Watermark": {opts: maxMsg(64), fields: []fieldSpec{
		{1, "format_version", "uint32", formatV1},
		{2, "watermark_state", "E:WatermarkState", req},
		// V1: 1 … 2^63 − 1 when ADVANCED, absent when INITIAL.
		{3, "created_at", "int64", none},
		{4, "envelope_counter", "uint64", maxU(1<<63 - 1)},
	}},
}

// trustDocMessages are the warden.v1 messages of signing-and-updates
// §4.1–§4.7 (issue #68). The control plane sends them to the server as
// opaque signed bytes (agent-api TrustDocument.document), so, as the
// envelope, no redaction or class-table walk may reach them.
var trustDocMessages = map[string]bool{
	"SignedDocument": true, "ReleaseKeyStatementBody": true, "KeysetBody": true,
	"KeyEntry": true, "CaEntry": true, "CheckpointKeyEntry": true,
	"CatalogBody": true, "CatalogEntry": true, "CatalogStep": true,
	"ManifestBody": true, "EnabledPlaybook": true,
	"ReleaseBody": true, "Artifact": true,
}

// ipcTransportMessages are the IPC reply wrappers (executor-ipc §4.3,
// §4.5): the agent reads them from the socket and forwards only the signed
// container or the body inside, never the wrapper (R38), so no walk may
// reach them.
var ipcTransportMessages = map[string]bool{
	"IpcRefusal": true, "StatusReply": true, "TrustInstallReply": true, "ExecuteReply": true,
}

// localStateMessages are the warden.v1 messages of action-envelope §4.4a
// (issue #87) and §4.4.1 (issue #92): the executor's trust-state file and
// store records, local root-only state the
// agent never reads or writes. No class-table walk may reach them, and
// they are outside redaction.md R5's walk.
var localStateMessages = map[string]bool{
	"TrustStateFile": true, "TrustRecord": true, "UnfrozenPlaybook": true,
	// action-envelope §4.4.1 (issue #92): the executor store records.
	"ActionRecord": true, "KeyRecord": true, "Watermark": true,
}

// validityEntry is the row of CaEntry and CheckpointKeyEntry
// (signing-and-updates §4.4): a 32-byte fingerprint and a validity period
// (R13; MAX_CA_ENTRY_VALIDITY and MAX_KEY_VALIDITY stay hand-written).
func validityEntry() msgSpec {
	return msgSpec{opts: none, fields: []fieldSpec{
		{1, "fingerprint", "bytes", exactB(32)},
		{2, "not_before", "int64", docTime},
		{3, "not_after", "int64", docTime},
	}}
}

func beforeAfter(typ string) msgSpec {
	return msgSpec{opts: none, fields: []fieldSpec{
		{1, "before", typ, none},
		{2, "after", typ, none},
	}}
}

func beforeAfterBytes() msgSpec {
	return msgSpec{opts: none, fields: []fieldSpec{
		{1, "before_bytes", "uint64", none},
		{2, "after_bytes", "uint64", none},
	}}
}

// unitRequest is the row of a request whose only field is a systemd
// service unit (P3, P11–P14).
func unitRequest() msgSpec {
	return msgSpec{opts: none, fields: []fieldSpec{
		{1, "unit", "string", unitRef},
	}}
}

// Patterns and option sets the v1 table uses more than once.
const (
	uuidV7    = `^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`
	optUUIDv4 = `^(?:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})?$`
	optUUIDv7 = `^(?:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})?$`
	// action-envelope §4.2 fields 4 and 7.
	playbookID     = `^[a-z][a-z0-9-]{1,62}$`
	stepID         = `^[a-z][a-z0-9-]{0,62}$`
	idempotencyKey = `^[A-Za-z0-9._:-]+$`
	// typed-action-catalog §4.2.
	containerName = `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`
	containerID   = `^[0-9a-f]{64}$`
	containerAny  = `^(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,127}|[0-9a-f]{64})$`
	lowerHex      = `^[0-9a-f]+$`
)

var (
	formatV1 = o(minU(1), maxU(1))
	// signing-and-updates §4.3a–§4.6: a document sequence is
	// 1 … 2^63 − 1 and a document time 1 … 2^40 − 1.
	docSequence = o(minU(1), maxU(1<<63-1))
	docTime     = o(minI(1), maxI(1<<40-1))
	// typed-action-catalog §4.3 rule 1; the other path rules stay
	// hand-written.
	absPath = o(minB(1), maxB(4095))
	// V6: 256 bytes is systemd's unit name limit (UNIT_NAME_MAX), the
	// bound LogEvent.unit_id and DbInstanceHealth.unit_id already use; the
	// §4.2 pattern itself caps a name at 249.
	unitRef = o(maxB(256), pat(unitPattern))
	// V6: 128 bytes is the longest name the §4.2 container pattern allows
	// (1 + 127); a full container id is 64.
	containerRef = o(maxB(128), pat(containerAny))
)
