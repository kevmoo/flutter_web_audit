import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:test/test.dart';

const TypeMatcher<CheckFinding> _isCheckFinding = TypeMatcher<CheckFinding>();
const TypeMatcher<AuditFinding> _isAuditFinding = TypeMatcher<AuditFinding>();

/// Matches a [CheckFinding] with optional constraints on its fields.
TypeMatcher<CheckFinding> isCheckFinding({
  FindingId? ruleId,
  Severity? severity,
  Object? path,
  Object? message,
}) {
  var matcher = _isCheckFinding;
  if (ruleId != null) {
    matcher = matcher.having((CheckFinding f) => f.ruleId, 'ruleId', ruleId);
  }
  if (severity != null) {
    matcher = matcher.having(
      (CheckFinding f) => f.severity,
      'severity',
      severity,
    );
  }
  if (path != null) {
    matcher = matcher.having((CheckFinding f) => f.path, 'path', path);
  }
  if (message != null) {
    matcher = matcher.having((CheckFinding f) => f.message, 'message', message);
  }
  return matcher;
}

/// Matches an [AuditFinding] with optional constraints on its fields.
TypeMatcher<AuditFinding> isAuditFinding({
  FindingId? id,
  FindingSeverity? severity,
  FindingOwner? owner,
  FindingCategory? category,
  Object? title,
  Object? detail,
  Object? remediation,
  Object? upstreamIssue,
  Object? impactBytes,
}) {
  var matcher = _isAuditFinding;
  if (id != null) {
    matcher = matcher.having((AuditFinding f) => f.id, 'id', id);
  }
  if (severity != null) {
    matcher = matcher.having(
      (AuditFinding f) => f.severity,
      'severity',
      severity,
    );
  }
  if (owner != null) {
    matcher = matcher.having((AuditFinding f) => f.owner, 'owner', owner);
  }
  if (category != null) {
    matcher = matcher.having(
      (AuditFinding f) => f.category,
      'category',
      category,
    );
  }
  if (title != null) {
    matcher = matcher.having((AuditFinding f) => f.title, 'title', title);
  }
  if (detail != null) {
    matcher = matcher.having((AuditFinding f) => f.detail, 'detail', detail);
  }
  if (remediation != null) {
    matcher = matcher.having(
      (AuditFinding f) => f.remediation,
      'remediation',
      remediation,
    );
  }
  if (upstreamIssue != null) {
    matcher = matcher.having(
      (AuditFinding f) => f.upstreamIssue,
      'upstreamIssue',
      upstreamIssue,
    );
  }
  if (impactBytes != null) {
    matcher = matcher.having(
      (AuditFinding f) => f.impactBytes,
      'impactBytes',
      impactBytes,
    );
  }
  return matcher;
}
