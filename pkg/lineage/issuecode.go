package lineage

// IssueCode names what an import issue is about, from a fixed list. Unlike
// Issue.Message, a code never holds data from the input (IDs, names, URIs,
// namespaces, paths), so it can be counted in an import report that a team
// shares outside its own systems.
type IssueCode string

// Issue codes. Skip codes mark a record, or a part of one, that the import
// left out; the others mark a warning or an error about what it imported.
const (
	// OpenLineage.
	CodeOLUnknownSpecVersion IssueCode = "openlineage_unknown_spec_version"
	CodeOLStaticDatasetEvent IssueCode = "openlineage_dataset_event"
	CodeOLStaticJobEvent     IssueCode = "openlineage_job_event"
	CodeOLRunJobsDiffer      IssueCode = "openlineage_run_names_two_jobs"
	CodeOLRunStreaming       IssueCode = "openlineage_run_streaming"
	CodeOLRunConflictingEnd  IssueCode = "openlineage_run_conflicting_terminal_events"
	CodeOLRunNoEnd           IssueCode = "openlineage_run_without_terminal_event"
	CodeOLRunFailed          IssueCode = "openlineage_run_failed"
	CodeOLRunAborted         IssueCode = "openlineage_run_aborted"
	// CodeOLRunNotComplete: a run that did not complete (the five codes
	// above) whose edges are recorded with an outcome; not a skip.
	CodeOLRunNotComplete       IssueCode = "openlineage_run_not_complete"
	CodeOLRunTwoVersions       IssueCode = "openlineage_run_dataset_two_versions"
	CodeOLRunNoInputsOrOutputs IssueCode = "openlineage_run_without_inputs_or_outputs"
	CodeOLEmptyDatasetVersion  IssueCode = "openlineage_empty_dataset_version"
	CodeOLLegacyNamespace      IssueCode = "openlineage_older_namespace_form"
	CodeOLTableNameUnusable    IssueCode = "openlineage_not_a_table_name"

	// in-toto / SLSA.
	CodeNotProvenance          IssueCode = "intoto_not_provenance"
	CodeProvenanceInvalid      IssueCode = "intoto_provenance_invalid"
	CodeNoResolvedDependencies IssueCode = "intoto_no_resolved_dependencies"
	CodeDependencySkipped      IssueCode = "intoto_dependency_skipped"
	CodeDependencyIsSubject    IssueCode = "intoto_dependency_is_subject"
	CodeVersionAnnotation      IssueCode = "intoto_dataset_version_annotation_invalid"
	CodeKindChanged            IssueCode = "intoto_assumed_kind_changed"
	CodeKindKept               IssueCode = "intoto_declared_kind_kept"
	CodeRecordedAsTable        IssueCode = "intoto_dependency_recorded_as_table"
	CodeRecordedByURI          IssueCode = "intoto_dependency_recorded_by_uri"

	// Influence reports.
	CodeInvalidSignature IssueCode = "influence_invalid_signature"
	// CodeSignerOutOfScope: a trusted key or identity signed the record, but
	// the trust root does not trust it for what the record says.
	CodeSignerOutOfScope     IssueCode = "signer_out_of_scope"
	CodeSignedNamesByID      IssueCode = "influence_signed_report_names_artifact_by_id"
	CodeNotInSubject         IssueCode = "influence_not_in_statement_subject"
	CodeDuplicateMeasurement IssueCode = "influence_duplicate_measurement"
	CodeParseWarning         IssueCode = "influence_parse_warning"

	// Shared by more than one format.
	CodeExistingGraphInvalid IssueCode = "existing_graph_invalid"
	CodeInvalidArtifact      IssueCode = "invalid_artifact"
	CodeInvalidEdge          IssueCode = "invalid_edge"
	CodeSelfEdge             IssueCode = "self_edge_ignored"
	CodeSelfEdgeKept         IssueCode = "self_edge_kept"
	CodeClaimedAtNotRFC3339  IssueCode = "claimed_at_not_rfc3339"
	CodeURICredentialRemoved IssueCode = "uri_credentials_removed"
	CodeURICredentialDropped IssueCode = "uri_with_credentials_not_recorded"
	CodeURINormalized        IssueCode = "uri_normalized"
	CodeURINotRecorded       IssueCode = "uri_not_recorded"
	CodeURIAmbiguous         IssueCode = "uri_matches_several_artifacts"
	CodeJoinedByURI          IssueCode = "joined_by_uri"
	CodeJoinedByTableName    IssueCode = "joined_by_table_name"
	CodeDigestFacetUnusable  IssueCode = "digest_without_accepted_algorithm"
	CodeDigestNotRecorded    IssueCode = "digest_not_recorded"
	CodeDigestOtherVersion   IssueCode = "digest_matches_another_version"
	// CodeVersionInTwoArtifacts: two artifacts are the same version of the
	// same series (one joined by digest, one by name).
	CodeVersionInTwoArtifacts IssueCode = "version_in_two_artifacts"
	CodeValidEvidenceKept     IssueCode = "valid_evidence_kept"
	CodeCycle                 IssueCode = "cycle"
	// CodeTableWithAndWithoutVersion: after the import, a table is in the
	// graph both without a version and with versions.
	CodeTableWithAndWithoutVersion IssueCode = "table_with_and_without_version"
	// CodeDigestAlgorithmUnmatched: after the import, an artifact is known
	// by a digest in another algorithm than the graph's main one.
	CodeDigestAlgorithmUnmatched IssueCode = "digest_algorithm_unmatched"

	// CodeGraphValidation is an issue found when the merged graph is
	// validated before it is written.
	CodeGraphValidation IssueCode = "graph_validation"
)

// skipCodes are the codes for a record, or a part of one, left out.
var skipCodes = map[IssueCode]bool{
	CodeOLStaticDatasetEvent: true, CodeOLStaticJobEvent: true, CodeOLRunStreaming: true,
	CodeOLRunConflictingEnd: true, CodeOLRunNoEnd: true, CodeOLRunFailed: true, CodeOLRunAborted: true,
	CodeOLRunNoInputsOrOutputs: true,
	CodeNotProvenance:          true, CodeProvenanceInvalid: true, CodeDependencySkipped: true, CodeDependencyIsSubject: true,
	CodeInvalidArtifact: true, CodeInvalidEdge: true, CodeSelfEdge: true,
}

// IssueCodes lists every code, in the order above.
func IssueCodes() []IssueCode {
	return []IssueCode{
		CodeOLUnknownSpecVersion, CodeOLStaticDatasetEvent, CodeOLStaticJobEvent, CodeOLRunJobsDiffer,
		CodeOLRunStreaming, CodeOLRunConflictingEnd, CodeOLRunNoEnd, CodeOLRunFailed, CodeOLRunAborted, CodeOLRunNotComplete,
		CodeOLRunTwoVersions, CodeOLRunNoInputsOrOutputs, CodeOLEmptyDatasetVersion, CodeOLLegacyNamespace,
		CodeOLTableNameUnusable,
		CodeNotProvenance, CodeProvenanceInvalid, CodeNoResolvedDependencies, CodeDependencySkipped,
		CodeDependencyIsSubject, CodeVersionAnnotation, CodeKindChanged, CodeKindKept, CodeRecordedAsTable, CodeRecordedByURI,
		CodeInvalidSignature, CodeSignerOutOfScope, CodeSignedNamesByID, CodeNotInSubject, CodeDuplicateMeasurement, CodeParseWarning,
		CodeExistingGraphInvalid, CodeInvalidArtifact, CodeInvalidEdge, CodeSelfEdge, CodeSelfEdgeKept, CodeClaimedAtNotRFC3339,
		CodeURICredentialRemoved, CodeURICredentialDropped, CodeURINormalized, CodeURINotRecorded, CodeURIAmbiguous,
		CodeJoinedByURI, CodeJoinedByTableName, CodeDigestFacetUnusable, CodeDigestNotRecorded,
		CodeDigestOtherVersion, CodeVersionInTwoArtifacts, CodeValidEvidenceKept, CodeCycle, CodeTableWithAndWithoutVersion, CodeDigestAlgorithmUnmatched, CodeGraphValidation,
	}
}

// Known reports whether c is one of IssueCodes.
func (c IssueCode) Known() bool {
	for _, k := range IssueCodes() {
		if c == k {
			return true
		}
	}
	return false
}

// Skip reports whether c marks a record, or part of one, left out.
func (c IssueCode) Skip() bool { return skipCodes[c] }
