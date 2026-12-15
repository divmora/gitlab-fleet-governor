package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
)

// ExportFormat specifies the target serial format for the audit report.
type ExportFormat string

const (
	FormatXLSX     ExportFormat = "xlsx"
	FormatJSON     ExportFormat = "json"
	FormatCSV      ExportFormat = "csv"
	FormatMarkdown ExportFormat = "markdown"
	FormatHTML     ExportFormat = "html"
	FormatTable    ExportFormat = "table"
	FormatSARIF    ExportFormat = "sarif"
)

// ParseExportFormat parses a user-provided format string.
func ParseExportFormat(f string) (ExportFormat, error) {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "xlsx", "excel":
		return FormatXLSX, nil
	case "json", "js":
		return FormatJSON, nil
	case "csv":
		return FormatCSV, nil
	case "markdown", "md", "gfm":
		return FormatMarkdown, nil
	case "html", "htm":
		return FormatHTML, nil
	case "table", "tbl", "text", "summary":
		return FormatTable, nil
	case "sarif":
		return FormatSARIF, nil
	default:
		return "", fmt.Errorf("unsupported audit report format %q (valid: xlsx, json, csv, markdown, html, sarif, table)", f)
	}
}

// FormatForFile infers the export format from an output file name, falling
// back to the table format for unknown extensions.
func FormatForFile(name string) ExportFormat {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".sarif") || strings.HasSuffix(lower, ".sarif.json") {
		return FormatSARIF
	}
	switch filepath.Ext(lower) {
	case ".xlsx":
		return FormatXLSX
	case ".json":
		return FormatJSON
	case ".csv":
		return FormatCSV
	case ".md", ".markdown":
		return FormatMarkdown
	case ".html", ".htm":
		return FormatHTML
	default:
		return FormatTable
	}
}

// ExportAuditReport renders the audit report to out in the requested format.
// xlsxOpts applies to the xlsx format only.
func ExportAuditReport(report *audit.AuditReport, format ExportFormat, out io.Writer, xlsxOpts ...XLSXOptions) error {
	if report == nil {
		return fmt.Errorf("audit report cannot be nil")
	}
	if out == nil {
		return fmt.Errorf("output writer cannot be nil")
	}

	switch format {
	case FormatXLSX:
		return GenerateXLSX(report, out, xlsxOpts...)
	case FormatJSON:
		return exportJSON(report, out)
	case FormatCSV:
		return exportCSV(report, out)
	case FormatMarkdown:
		return exportMarkdown(report, out)
	case FormatHTML:
		return exportHTML(report, out)
	case FormatTable:
		return exportTable(report, out)
	case FormatSARIF:
		return ExportSARIF(report, out)
	default:
		return fmt.Errorf("unsupported export format: %s", format)
	}
}

func exportJSON(report *audit.AuditReport, out io.Writer) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func exportCSV(report *audit.AuditReport, out io.Writer) error {
	w := csv.NewWriter(out)
	defer w.Flush()

	headers := []string{
		"Category",
		"Project ID",
		"Project Name",
		"Project Path",
		"Project State",
		"Project URL",
		"Entity Name",
		"Role / Branch / Env",
		"Account Type",
		"Status",
		"Violation Type",
		"Details",
		"Remediation",
	}
	multi := report.IsMultiInstance()
	if multi {
		headers = append([]string{"Instance"}, headers...)
	}
	if err := w.Write(headers); err != nil {
		return err
	}
	writeRow := func(instance string, row []string) error {
		if multi {
			row = append([]string{instance}, row...)
		}
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		return w.Write(row)
	}

	for _, f := range report.UserAccessFindings {
		row := []string{
			"user_access",
			strconv.FormatInt(f.ProjectID, 10),
			f.ProjectName,
			f.ProjectPath,
			f.ProjectStatus,
			f.ProjectWebURL,
			"@" + f.Username + " (" + f.Name + ")",
			f.AccessRoleName,
			f.AccountType,
			string(f.Severity),
			f.ViolationType,
			f.Details,
			f.Remediation,
		}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}

	for _, f := range report.BotAccessFindings {
		row := []string{
			"bots_and_service_accounts",
			strconv.FormatInt(f.ProjectID, 10),
			f.ProjectName,
			f.ProjectPath,
			f.ProjectStatus,
			f.ProjectWebURL,
			"@" + f.Username + " (" + f.Name + ")",
			f.AccessRoleName,
			f.AccountType,
			string(f.Severity),
			f.ViolationType,
			f.Details,
			f.Remediation,
		}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}

	for _, f := range report.ProtectedBranchFindings {
		row := []string{
			"protected_branches",
			strconv.FormatInt(f.ProjectID, 10),
			f.ProjectName,
			f.ProjectPath,
			f.ProjectStatus,
			f.ProjectWebURL,
			f.BranchName,
			f.PushAccessLevelsSummary,
			"N/A",
			string(f.Severity),
			strings.Join(f.Violations, "; "),
			f.Details,
			f.Remediation,
		}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}

	for _, f := range report.ProtectedEnvFindings {
		row := []string{
			"protected_environments",
			strconv.FormatInt(f.ProjectID, 10),
			f.ProjectName,
			f.ProjectPath,
			f.ProjectStatus,
			f.ProjectWebURL,
			f.EnvironmentName,
			f.DeployAccessLevelsSummary,
			"N/A",
			string(f.Severity),
			strings.Join(f.Violations, "; "),
			f.Details,
			f.Remediation,
		}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}

	for _, f := range report.PipelineRetentionFindings {
		row := []string{
			"Pipeline Retention",
			strconv.FormatInt(f.ProjectID, 10),
			f.ProjectName,
			f.ProjectPath,
			f.ProjectStatus,
			f.ProjectWebURL,
			fmt.Sprintf("Retention: %dd (%ds)", f.RetentionDays, f.RetentionSeconds),
			fmt.Sprintf("Stale: %d (Oldest: #%d)", f.StalePipelinesCount, f.OldestPipelineID),
			"N/A",
			string(f.Severity),
			f.ViolationType,
			f.Details,
			f.Remediation,
		}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}

	for _, f := range report.RepositoryFileFindings {
		row := []string{
			"Repository Files",
			strconv.FormatInt(f.ProjectID, 10),
			f.ProjectName,
			f.ProjectPath,
			f.ProjectStatus,
			f.ProjectWebURL,
			fmt.Sprintf("File: %s (Branch: %s)", f.FilePath, f.TargetBranch),
			f.ViolationType,
			"N/A",
			string(f.Severity),
			f.ViolationType,
			f.Details,
			f.Remediation,
		}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}

	for _, f := range report.ProtectedTagFindings {
		row := []string{
			"Protected Tags",
			strconv.FormatInt(f.ProjectID, 10),
			f.ProjectName,
			f.ProjectPath,
			f.ProjectStatus,
			f.ProjectWebURL,
			f.TagNamePattern,
			f.CreateAccessLevelsSummary,
			"N/A",
			string(f.Severity),
			strings.Join(f.Violations, "; "),
			f.Details,
			f.Remediation,
		}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}

	for _, f := range report.DeployKeyFindings {
		access := "Read-only"
		if f.CanPush {
			access = "Read-write"
		}
		row := []string{"Deploy Keys", strconv.FormatInt(f.ProjectID, 10), f.ProjectName, f.ProjectPath, f.ProjectStatus, f.ProjectWebURL,
			f.KeyTitle, access, "Deploy Key", string(f.Severity), strings.Join(f.Violations, "; "), f.Details, f.Remediation}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}
	for _, f := range report.DeployTokenFindings {
		row := []string{"Deploy Tokens", strconv.FormatInt(f.OwnerID, 10), f.OwnerType, f.OwnerPath, f.ProjectStatus, f.OwnerWebURL,
			f.TokenName, strings.Join(f.Scopes, " "), "Deploy Token", string(f.Severity), strings.Join(f.Violations, "; "), f.Details, f.Remediation}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}
	for _, f := range report.AccessTokenFindings {
		row := []string{"Access Tokens", strconv.FormatInt(accessTokenOwnerID(f), 10), f.TokenType, f.Owner(), f.ProjectStatus, accessTokenURL(f),
			f.TokenName, strings.Join(f.Scopes, " "), "Access Token", string(f.Severity), strings.Join(f.Violations, "; "), f.Details, f.Remediation}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}
	for _, sk := range report.AccessTokensNotChecked {
		row := []string{"Access Tokens", "", sk.TokenType, "", "", "",
			"", "", "Access Token", "NOT CHECKED", "Not Checked", sk.Reason, "Run the audit with an administrator token to check personal access tokens"}
		if err := writeRow(sk.Instance, row); err != nil {
			return err
		}
	}
	for _, f := range report.GroupSettingFindings {
		row := []string{"Group Settings", strconv.FormatInt(f.GroupID, 10), "group", f.GroupPath, "", f.GroupWebURL,
			f.GroupPath, f.Visibility, "Group", string(f.Severity), strings.Join(f.Violations, "; "), f.Details, f.Remediation}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}
	for _, f := range report.InstanceUserFindings {
		row := []string{"Instance Users", strconv.FormatInt(f.UserID, 10), f.Name, f.Username, f.State, f.WebURL,
			f.Username, f.Roles() + "; 2FA " + f.TwoFactorLabel(), f.AccountType, string(f.Severity), f.ViolationType, f.Details, f.Remediation}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}
	for _, sk := range report.ModulesNotChecked {
		row := []string{"Not Checked", "", "", "", "", "", sk.Module, "", "", "NOT CHECKED", "Not Checked", sk.Reason, ""}
		if err := writeRow(sk.Instance, row); err != nil {
			return err
		}
	}
	for _, f := range report.PolicyDriftFindings {
		row := []string{"Policy Drift", strconv.FormatInt(f.ResourceID, 10), f.ResourceType, f.ResourcePath, f.ProjectStatus, f.ResourceWebURL,
			f.Section, "", "Policy Section", string(f.Severity), strings.Join(f.Changes, "; "), f.Details, f.Remediation}
		if err := writeRow(f.Instance, row); err != nil {
			return err
		}
	}
	for _, e := range report.AuditErrors {
		row := []string{"Audit Error", strconv.FormatInt(e.ResourceID, 10), e.ResourceType, e.ResourcePath, "", e.ResourceWebURL,
			e.Module, "", "Audit Check", "ERROR", "Check Failed", e.Error, "Findings from this module are missing for this " + e.ResourceType + "; fix the error and re-run the audit."}
		if err := writeRow(e.Instance, row); err != nil {
			return err
		}
	}

	return nil
}

func exportMarkdown(report *audit.AuditReport, out io.Writer) error {
	var sb strings.Builder
	sb.WriteString("# GitLab Fleet Compliance & Security Audit Report\n\n")
	sb.WriteString(fmt.Sprintf("**Governor Version**: `%s`  \n", report.GovernorVersion))
	sb.WriteString(fmt.Sprintf("**Generated At**: %s  \n", report.GeneratedAt.UTC().Format(time.RFC1123)))
	sb.WriteString(fmt.Sprintf("**Scan Duration**: %s  \n", report.DurationString))
	sb.WriteString(fmt.Sprintf("**Audited By**: %s  \n", escapeMD(report.InitiatorDescription())))
	sb.WriteString(fmt.Sprintf("**Active Modules**: `%s`  \n\n", strings.Join(report.ActiveModules, "`, `")))

	sb.WriteString("## Executive Summary\n\n")
	sb.WriteString("| Metric | Value |\n")
	sb.WriteString("|---|---:|\n")
	sb.WriteString(fmt.Sprintf("| GitLab Fleet Governor Version | `%s` |\n", report.GovernorVersion))
	sb.WriteString(fmt.Sprintf("| Audit Initiator (Token Identity) | %s |\n", escapeMD(report.InitiatorDescription())))
	sb.WriteString(fmt.Sprintf("| Total Repositories Scanned | %d |\n", report.Summary.TotalProjectsScanned))
	sb.WriteString(fmt.Sprintf("| Active Repositories | %d |\n", report.Summary.ActiveProjectsCount))
	sb.WriteString(fmt.Sprintf("| Archived Repositories | %d |\n", report.Summary.ArchivedProjectsCount))
	if report.Summary.PendingDeletionProjectsCount > 0 {
		sb.WriteString(fmt.Sprintf("| Pending Deletion Repositories | %d |\n", report.Summary.PendingDeletionProjectsCount))
	}
	sb.WriteString(fmt.Sprintf("| Fully Compliant Repositories | %d |\n", report.Summary.CompliantProjectsCount))
	sb.WriteString(fmt.Sprintf("| Non-Compliant Repositories | %d |\n", report.Summary.NonCompliantProjectsCount))
	sb.WriteString(fmt.Sprintf("| Incomplete Repositories (checks failed) | %d |\n", report.Summary.IncompleteProjectsCount))
	sb.WriteString(fmt.Sprintf("| Failed Audit Checks | %d |\n", report.Summary.AuditErrorCount))
	sb.WriteString(fmt.Sprintf("| Total Audit Violations | **%d** |\n", report.Summary.TotalViolations))
	sb.WriteString(fmt.Sprintf("| Critical Severity Violations | **%d** |\n", report.Summary.CriticalSeverityCount))
	sb.WriteString(fmt.Sprintf("| High Severity Violations | **%d** |\n", report.Summary.HighSeverityCount))
	sb.WriteString(fmt.Sprintf("| Medium Severity Violations | %d |\n", report.Summary.MediumSeverityCount))
	sb.WriteString(fmt.Sprintf("| Low Severity Violations | %d |\n", report.Summary.LowSeverityCount))
	sb.WriteString(fmt.Sprintf("| Human User Violations | %d |\n", report.Summary.HumanUserViolations))
	sb.WriteString(fmt.Sprintf("| Bot / Service Account Violations | %d |\n", report.Summary.BotUserViolations))
	sb.WriteString(fmt.Sprintf("| Pipeline Retention Violations | %d |\n", report.Summary.PipelineRetentionViolations))
	sb.WriteString(fmt.Sprintf("| Repository File Violations | %d |\n", report.Summary.RepositoryFileViolations))
	sb.WriteString(fmt.Sprintf("| Protected Tag Violations | %d |\n", report.Summary.ProtectedTagViolations))
	sb.WriteString(fmt.Sprintf("| Deploy Key Violations | %d |\n", report.Summary.DeployKeyViolations))
	sb.WriteString(fmt.Sprintf("| Deploy Token Violations | %d |\n", report.Summary.DeployTokenViolations))
	sb.WriteString(fmt.Sprintf("| Access Token Violations | %d |\n", report.Summary.AccessTokenViolations))
	sb.WriteString(fmt.Sprintf("| Group Setting Violations | %d |\n", report.Summary.GroupSettingViolations))
	sb.WriteString(fmt.Sprintf("| Policy Drift Violations | %d |\n", report.Summary.PolicyDriftViolations))
	sb.WriteString(fmt.Sprintf("| Instance User Violations | %d |\n", report.Summary.InstanceUserViolations))
	sb.WriteString(fmt.Sprintf("| Unique Fleet Users Discovered | %d |\n\n", len(report.UserDirectory)))

	if report.IsIncomplete() {
		sb.WriteString("## Audit Errors\n\n")
		sb.WriteString(fmt.Sprintf("> **This audit is incomplete.** %d check(s) failed on %d project(s) and %d group(s). Findings from the failed modules are missing for these resources.\n\n",
			report.Summary.AuditErrorCount, report.Summary.IncompleteProjectsCount, report.Summary.IncompleteGroupsCount))
		sb.WriteString("| Resource | Type | Module | Error |\n")
		sb.WriteString("|---|---|---|---|\n")
		for _, e := range report.AuditErrors {
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | `%s` | %s |\n",
				escapeMD(audit.Label(e.Instance, e.ResourcePath)), mdURL(e.ResourceWebURL), e.ResourceType, e.Module, escapeMD(e.Error)))
		}
		sb.WriteString("\n")
	}

	if report.IsMultiInstance() {
		sb.WriteString("## GitLab Instances\n\n")
		sb.WriteString("| Instance | API URL | Audited As | Projects | Violations | Status |\n")
		sb.WriteString("|---|---|---|---:|---:|---|\n")
		for _, in := range report.Instances {
			sb.WriteString(fmt.Sprintf("| `%s` | %s | %s | %d | %d | %s |\n",
				escapeMD(in.Name), escapeMD(in.BaseURL), escapeMD(instanceIdentity(in)), in.ProjectsScanned, in.Violations, escapeMD(instanceStatus(in))))
		}
		sb.WriteString("\n")
	}

	// Commercial Licensing & Statutory Attestation Section
	if report.LicenseAttestation != nil {
		att := report.LicenseAttestation
		verStr := att.GovernorVersion
		if verStr == "" {
			verStr = report.GovernorVersion
		}
		sb.WriteString("## Commercial Licensing & Statutory Attestation\n\n")
		sb.WriteString("| Attestation Property | Record Value |\n")
		sb.WriteString("|---|---|\n")
		sb.WriteString(fmt.Sprintf("| **GitLab Fleet Governor Version** | `%s` |\n", verStr))
		sb.WriteString(fmt.Sprintf("| **Governing License Model** | `%s` |\n", att.LicenseModel))
		sb.WriteString(fmt.Sprintf("| **Entitlement Status** | `%s` |\n", att.Status))
		sb.WriteString(fmt.Sprintf("| **Licensed Customer / Entity** | %s |\n", escapeMD(att.LicensedTo)))
		sb.WriteString(fmt.Sprintf("| **Subscription Tier** | %s |\n", att.Tier))
		capStr := fmt.Sprintf("%d Projects", att.MaxProjects)
		if att.MaxProjects == 0 {
			capStr = "Unlimited Projects"
		}
		sb.WriteString(fmt.Sprintf("| **Fleet Capacity Limit** | %s |\n", capStr))
		sb.WriteString(fmt.Sprintf("| **Governed Projects in Audit** | %d Projects |\n", att.DiscoveredProjects))
		sb.WriteString(fmt.Sprintf("| **Apache 2.0 Change Date** | %s |\n", att.ChangeDate))
		sb.WriteString(fmt.Sprintf("| **Statutory Compliance Attestation** | *%s* |\n\n", escapeMD(att.AttestationStatement)))
	}

	// Human User Access Section
	if len(report.UserAccessFindings) > 0 {
		sb.WriteString("## 1. Human User Access & Expiration Audit (`user_access`)\n\n")
		sb.WriteString("| Project | State | Username | Role | Expiration | Status | Details | Remediation |\n")
		sb.WriteString("|---|---|---|---|---|:---:|---|---|\n")
		for _, f := range report.UserAccessFindings {
			exp := "None (Indefinite)"
			if f.HasExpiration {
				exp = f.ExpiresAt
			}
			badge := formatBadge(f.Severity)
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | @%s | %s | %s | %s | %s | %s |\n",
				escapeMD(audit.Label(f.Instance, f.ProjectPath)), mdURL(f.ProjectWebURL), f.ProjectStatus, f.Username, f.AccessRoleName, exp, badge, escapeMD(f.Details), escapeMD(f.Remediation)))
		}
		sb.WriteString("\n")
	}

	// Bots & Service Accounts Section
	if len(report.BotAccessFindings) > 0 {
		sb.WriteString("## 2. Bots & Service Accounts Audit\n\n")
		sb.WriteString("| Project | State | Bot / Account | Role | Expiration | Status | Details | Remediation |\n")
		sb.WriteString("|---|---|---|---|---|:---:|---|---|\n")
		for _, f := range report.BotAccessFindings {
			exp := "None (Indefinite)"
			if f.HasExpiration {
				exp = f.ExpiresAt
			}
			badge := formatBadge(f.Severity)
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | @%s (%s) | %s | %s | %s | %s | %s |\n",
				escapeMD(audit.Label(f.Instance, f.ProjectPath)), mdURL(f.ProjectWebURL), f.ProjectStatus, f.Username, escapeMD(f.Name), f.AccessRoleName, exp, badge, escapeMD(f.Details), escapeMD(f.Remediation)))
		}
		sb.WriteString("\n")
	}

	// Protected Branches Section
	if len(report.ProtectedBranchFindings) > 0 {
		sb.WriteString("## 3. Protected Branches Compliance Audit (`protected_branches`)\n\n")
		sb.WriteString("| Project | State | Branch | Force Push | Code Owner | Push Access | Status | Details | Remediation |\n")
		sb.WriteString("|---|---|---|:---:|:---:|---|:---:|---|---|\n")
		for _, f := range report.ProtectedBranchFindings {
			fp := "No"
			if f.AllowForcePush {
				fp = "**YES**"
			}
			co := "Yes"
			if !f.CodeOwnerApprovalRequired {
				co = "**NO**"
				if noCodeOwnersFile(f) {
					co = "No (no CODEOWNERS)"
				}
			}
			badge := formatBadge(f.Severity)
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | `%s` | %s | %s | %s | %s | %s | %s |\n",
				escapeMD(audit.Label(f.Instance, f.ProjectPath)), mdURL(f.ProjectWebURL), f.ProjectStatus, f.BranchName, fp, co, escapeMD(f.PushAccessLevelsSummary), badge, escapeMD(f.Details), escapeMD(f.Remediation)))
		}
		sb.WriteString("\n")
	}

	// Protected Environments Section
	if len(report.ProtectedEnvFindings) > 0 {
		sb.WriteString("## 4. Protected Environments Deployment Audit (`protected_environments`)\n\n")
		sb.WriteString("| Project | State | Environment | Prod? | Approvals Required | Deploy Access | Status | Details | Remediation |\n")
		sb.WriteString("|---|---|---|:---:|:---:|---|:---:|---|---|\n")
		for _, f := range report.ProtectedEnvFindings {
			prod := "No"
			if f.IsProduction {
				prod = "**Yes**"
			}
			badge := formatBadge(f.Severity)
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | `%s` | %s | %d | %s | %s | %s | %s |\n",
				escapeMD(audit.Label(f.Instance, f.ProjectPath)), mdURL(f.ProjectWebURL), f.ProjectStatus, f.EnvironmentName, prod, f.RequiredApprovalCount, escapeMD(f.DeployAccessLevelsSummary), badge, escapeMD(f.Details), escapeMD(f.Remediation)))
		}
		sb.WriteString("\n")
	}

	// Pipeline Retention Section
	if len(report.PipelineRetentionFindings) > 0 {
		sb.WriteString("## 5. Pipeline Retention & Cleanup Audit (`pipeline_retention`)\n\n")
		sb.WriteString("| Project | State | Retention Policy | Stale Pipelines | Oldest Pipeline | Status | Violation Type | Details | Remediation |\n")
		sb.WriteString("|---|---|---|:---:|---|:---:|---|---|---|\n")
		for _, f := range report.PipelineRetentionFindings {
			policy := "Disabled (0s)"
			if f.HasRetentionConfigured {
				policy = fmt.Sprintf("%dd (%ds)", f.RetentionDays, f.RetentionSeconds)
			}
			oldest := "-"
			if f.OldestPipelineID > 0 {
				oldest = fmt.Sprintf("#%d (%dd old)", f.OldestPipelineID, f.OldestPipelineAgeDays)
			}
			badge := formatBadge(f.Severity)
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | %s | %d | %s | %s | %s | %s | %s |\n",
				escapeMD(audit.Label(f.Instance, f.ProjectPath)), mdURL(f.ProjectWebURL), f.ProjectStatus, policy, f.StalePipelinesCount, oldest, badge, escapeMD(f.ViolationType), escapeMD(f.Details), escapeMD(f.Remediation)))
		}
		sb.WriteString("\n")
	}

	// Repository Files Section
	if len(report.RepositoryFileFindings) > 0 {
		sb.WriteString("## 6. Repository Files Compliance Audit (`repository_files`)\n\n")
		sb.WriteString("| Project | State | File Path | Branch | Status | Violation Type | Details | Remediation |\n")
		sb.WriteString("|---|---|---|---|:---:|---|---|---|\n")
		for _, f := range report.RepositoryFileFindings {
			badge := formatBadge(f.Severity)
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | `%s` | `%s` | %s | %s | %s | %s |\n",
				escapeMD(audit.Label(f.Instance, f.ProjectPath)), mdURL(f.ProjectWebURL), f.ProjectStatus, escapeMD(f.FilePath), escapeMD(f.TargetBranch), badge, escapeMD(f.ViolationType), escapeMD(f.Details), escapeMD(f.Remediation)))
		}
		sb.WriteString("\n")
	}

	// Protected Tags Section
	if len(report.ProtectedTagFindings) > 0 {
		sb.WriteString("## 7. Protected Tags Compliance Audit (`protected_tags`)\n\n")
		sb.WriteString("| Project | State | Tag Pattern | Protected? | Create Access | Status | Details | Remediation |\n")
		sb.WriteString("|---|---|---|:---:|---|:---:|---|---|\n")
		for _, f := range report.ProtectedTagFindings {
			isProt := "No"
			if f.IsProtected {
				isProt = "Yes"
			}
			badge := formatBadge(f.Severity)
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | `%s` | %s | %s | %s | %s | %s |\n",
				escapeMD(audit.Label(f.Instance, f.ProjectPath)), mdURL(f.ProjectWebURL), f.ProjectStatus, escapeMD(f.TagNamePattern), isProt, escapeMD(f.CreateAccessLevelsSummary), badge, escapeMD(f.Details), escapeMD(f.Remediation)))
		}
		sb.WriteString("\n")
	}

	if len(report.DeployKeyFindings) > 0 {
		sb.WriteString("## 8. Deploy Keys Audit (`deploy_keys`)\n\n")
		sb.WriteString("| Project | State | Key | Access | Age (days) | Status | Details | Remediation |\n")
		sb.WriteString("|---|---|---|:---:|---:|:---:|---|---|\n")
		for _, f := range report.DeployKeyFindings {
			access := "Read-only"
			if f.CanPush {
				access = "Read-write"
			}
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | %s | %s | %d | %s | %s | %s |\n",
				escapeMD(audit.Label(f.Instance, f.ProjectPath)), mdURL(f.ProjectWebURL), f.ProjectStatus, escapeMD(f.KeyTitle), access, f.AgeDays, formatBadge(f.Severity), escapeMD(f.Details), escapeMD(f.Remediation)))
		}
		sb.WriteString("\n")
	}

	if len(report.DeployTokenFindings) > 0 {
		sb.WriteString("## 9. Deploy Tokens Audit (`deploy_tokens`)\n\n")
		sb.WriteString("| Owner | Type | Token | Scopes | Expires | Status | Details | Remediation |\n")
		sb.WriteString("|---|---|---|---|---|:---:|---|---|\n")
		for _, f := range report.DeployTokenFindings {
			expires := f.ExpiresAt
			if expires == "" {
				expires = "Never"
			}
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | %s | %s | %s | %s | %s | %s |\n",
				escapeMD(audit.Label(f.Instance, f.OwnerPath)), mdURL(f.OwnerWebURL), f.OwnerType, escapeMD(f.TokenName), escapeMD(strings.Join(f.Scopes, ", ")), expires, formatBadge(f.Severity), escapeMD(f.Details), escapeMD(f.Remediation)))
		}
		sb.WriteString("\n")
	}

	if len(report.AccessTokenFindings) > 0 || len(report.AccessTokensNotChecked) > 0 {
		sb.WriteString("## 9b. Access Tokens Audit (`access_tokens`)\n\n")
		if len(report.AccessTokenFindings) > 0 {
			sb.WriteString("| Owner | Type | Token | Scopes | Last Used | Expires | Status | Details | Remediation |\n")
			sb.WriteString("|---|---|---|---|---|---|:---:|---|---|\n")
			for _, f := range report.AccessTokenFindings {
				sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | %s | %s | %s | %s | %s | %s | %s |\n",
					escapeMD(audit.Label(f.Instance, f.Owner())), mdURL(accessTokenURL(f)), f.TokenType, escapeMD(f.TokenName), escapeMD(strings.Join(f.Scopes, ", ")),
					orNever(f.LastUsedAt), orNever(f.ExpiresAt), formatBadge(f.Severity), escapeMD(f.Details), escapeMD(f.Remediation)))
			}
			sb.WriteString("\n")
		}
		for _, sk := range report.AccessTokensNotChecked {
			sb.WriteString(fmt.Sprintf("- **Not checked:** %s access tokens: %s\n", audit.Label(sk.Instance, sk.TokenType), escapeMD(sk.Reason)))
		}
		if len(report.AccessTokensNotChecked) > 0 {
			sb.WriteString("\n")
		}
	}

	if len(report.GroupSettingFindings) > 0 {
		sb.WriteString("## 10. Group Settings Audit (`group_settings`)\n\n")
		sb.WriteString("| Group | Visibility | 2FA Required | Project Creation | Status | Details | Remediation |\n")
		sb.WriteString("|---|---|:---:|---|:---:|---|---|\n")
		for _, f := range report.GroupSettingFindings {
			sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | %s | %s | %s | %s | %s |\n",
				escapeMD(audit.Label(f.Instance, f.GroupPath)), mdURL(f.GroupWebURL), f.Visibility, yesNo(f.RequireTwoFactorAuth), f.ProjectCreationLevel, formatBadge(f.Severity), escapeMD(f.Details), escapeMD(f.Remediation)))
		}
		sb.WriteString("\n")
	}

	// User Directory Section
	if len(report.UserDirectory) > 0 {
		sb.WriteString("## 11. Fleet User Directory\n\n")
		sb.WriteString("| ID | Username | Full Name | Account Type | State | Projects Access |\n")
		sb.WriteString("|---|---|---|---|---|---:|\n")
		for _, u := range report.UserDirectory {
			sb.WriteString(fmt.Sprintf("| %d | [@%s](%s) | %s | %s | %s | %d |\n",
				u.ID, escapeMD(audit.Label(u.Instance, u.Username)), mdURL(u.WebURL), escapeMD(u.Name), u.AccountType, u.State, u.ProjectsCount))
		}
		sb.WriteString("\n")
	}

	if len(report.PolicyDriftFindings) > 0 || len(report.PolicyDriftNotChecked) > 0 {
		sb.WriteString("## 12. Policy Drift Audit (`policy_drift`)\n\n")
		if len(report.PolicyDriftFindings) > 0 {
			sb.WriteString("| Resource | Type | Section | Status | Details | Remediation |\n")
			sb.WriteString("|---|---|---|:---:|---|---|\n")
			for _, f := range report.PolicyDriftFindings {
				sb.WriteString(fmt.Sprintf("| [%s](%s) | %s | `%s` | %s | %s | %s |\n",
					escapeMD(audit.Label(f.Instance, f.ResourcePath)), mdURL(f.ResourceWebURL), f.ResourceType, f.Section, formatBadge(f.Severity), escapeMD(f.Details), escapeMD(f.Remediation)))
			}
			sb.WriteString("\n")
		}
		for _, sk := range report.PolicyDriftNotChecked {
			sb.WriteString(fmt.Sprintf("- **Not checked:** `%s`: %s\n", audit.Label(sk.Instance, sk.Section), escapeMD(sk.Reason)))
		}
		if len(report.PolicyDriftNotChecked) > 0 {
			sb.WriteString("\n")
		}
	}

	if len(report.InstanceUserFindings) > 0 || len(report.ModulesNotChecked) > 0 {
		sb.WriteString("## 13. Instance Users Audit (`instance_users`)\n\n")
		if len(report.InstanceUserFindings) > 0 {
			sb.WriteString(fmt.Sprintf("Administrators: %d | External users: %d | Users without 2FA: %d\n\n",
				report.Summary.InstanceAdminsCount, report.Summary.ExternalUsersCount, report.Summary.UsersWithoutTwoFactorCount))
			sb.WriteString("| User | Name | Roles | 2FA | Account Type | Last Activity | Status | Details | Remediation |\n")
			sb.WriteString("|---|---|---|:---:|---|---|:---:|---|---|\n")
			for _, f := range report.InstanceUserFindings {
				sb.WriteString(fmt.Sprintf("| [@%s](%s) | %s | %s | %s | %s | %s | %s | %s | %s |\n",
					escapeMD(audit.Label(f.Instance, f.Username)), mdURL(f.WebURL), escapeMD(f.Name), f.Roles(), f.TwoFactorLabel(), f.AccountType, f.LastActivityOn, formatBadge(f.Severity), escapeMD(f.Details), escapeMD(f.Remediation)))
			}
			sb.WriteString("\n")
		}
		for _, sk := range report.ModulesNotChecked {
			sb.WriteString(fmt.Sprintf("- **Not checked:** `%s`: %s\n", audit.Label(sk.Instance, sk.Module), escapeMD(sk.Reason)))
		}
		if len(report.ModulesNotChecked) > 0 {
			sb.WriteString("\n")
		}
	}

	_, err := io.WriteString(out, sb.String())
	return err
}

func exportHTML(report *audit.AuditReport, out io.Writer) error {
	var sb strings.Builder
	sb.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>GitLab Fleet Compliance & Security Audit</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; margin: 30px; color: #24292e; background-color: #f6f8fa; }
  .container { max-width: 1400px; margin: 0 auto; background: #fff; padding: 30px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.12); }
  h1 { color: #1f497d; margin-top: 0; }
  h2 { color: #2c3e50; border-bottom: 2px solid #eaecef; padding-bottom: 8px; margin-top: 32px; }
  .meta { color: #586069; font-size: 14px; margin-bottom: 20px; }
  .badge { display: inline-block; padding: 3px 8px; font-size: 11px; font-weight: 700; border-radius: 12px; text-transform: uppercase; }
  .badge-critical { background-color: #fadbd8; color: #78281f; border: 1px solid #f5b7b1; }
  .badge-high { background-color: #fadbd8; color: #78281f; border: 1px solid #f5b7b1; }
  .badge-medium { background-color: #fcf3cf; color: #7d6608; border: 1px solid #f9e79f; }
  .badge-low { background-color: #fdebd0; color: #6e2c00; border: 1px solid #f5cba7; }
  .badge-pass { background-color: #d4efdf; color: #145a32; border: 1px solid #a9dfbf; }
  table { width: 100%; border-collapse: collapse; margin-top: 14px; margin-bottom: 24px; font-size: 13px; }
  th { background-color: #1f497d; color: #ffffff; text-align: left; padding: 10px; border: 1px solid #d1d5da; }
  td { padding: 8px 10px; border: 1px solid #e1e4e8; vertical-align: top; }
  tr:nth-child(even) { background-color: #fcfcfc; }
  a { color: #0366d6; text-decoration: none; }
  a:hover { text-decoration: underline; }
  .stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin: 20px 0; }
  .stat-card { background: #f6f8fa; border: 1px solid #e1e4e8; border-radius: 6px; padding: 16px; text-align: center; }
  .stat-val { font-size: 24px; font-weight: 700; color: #1f497d; margin-top: 6px; }
  .stat-val-danger { color: #cb2431; }
</style>
</head>
<body>
<div class="container">
<h1>GitLab Fleet Compliance & Security Audit</h1>
<div class="meta">Governor Version: ` + html.EscapeString(report.GovernorVersion) + ` | Generated: ` + report.GeneratedAt.UTC().Format(time.RFC1123) + ` | Scan Duration: ` + report.DurationString + ` | Audited By: ` + html.EscapeString(report.InitiatorDescription()) + `</div>

<div class="stat-grid">
  <div class="stat-card"><div>Repositories Scanned</div><div class="stat-val">` + strconv.Itoa(report.Summary.TotalProjectsScanned) + `</div></div>
  <div class="stat-card"><div>Active Repositories</div><div class="stat-val">` + strconv.Itoa(report.Summary.ActiveProjectsCount) + `</div></div>
  <div class="stat-card"><div>Archived Repositories</div><div class="stat-val">` + strconv.Itoa(report.Summary.ArchivedProjectsCount) + `</div></div>` + func() string {
		if report.Summary.PendingDeletionProjectsCount > 0 {
			return `
  <div class="stat-card"><div>Pending Deletion</div><div class="stat-val">` + strconv.Itoa(report.Summary.PendingDeletionProjectsCount) + `</div></div>`
		}
		return ""
	}() + `
  <div class="stat-card"><div>Fully Compliant</div><div class="stat-val">` + strconv.Itoa(report.Summary.CompliantProjectsCount) + `</div></div>
  <div class="stat-card"><div>Incomplete (Checks Failed)</div><div class="stat-val ` + dangerClass(report.Summary.IncompleteProjectsCount) + `">` + strconv.Itoa(report.Summary.IncompleteProjectsCount) + `</div></div>
  <div class="stat-card"><div>Total Violations</div><div class="stat-val ` + dangerClass(report.Summary.TotalViolations) + `">` + strconv.Itoa(report.Summary.TotalViolations) + `</div></div>
  <div class="stat-card"><div>Critical Severity</div><div class="stat-val ` + dangerClass(report.Summary.CriticalSeverityCount) + `">` + strconv.Itoa(report.Summary.CriticalSeverityCount) + `</div></div>
  <div class="stat-card"><div>High Severity</div><div class="stat-val ` + dangerClass(report.Summary.HighSeverityCount) + `">` + strconv.Itoa(report.Summary.HighSeverityCount) + `</div></div>
  <div class="stat-card"><div>Human Violations</div><div class="stat-val ` + dangerClass(report.Summary.HumanUserViolations) + `">` + strconv.Itoa(report.Summary.HumanUserViolations) + `</div></div>
  <div class="stat-card"><div>Bot / Token Violations</div><div class="stat-val">` + strconv.Itoa(report.Summary.BotUserViolations) + `</div></div>
  <div class="stat-card"><div>Retention Violations</div><div class="stat-val ` + dangerClass(report.Summary.PipelineRetentionViolations) + `">` + strconv.Itoa(report.Summary.PipelineRetentionViolations) + `</div></div>
  <div class="stat-card"><div>File Violations</div><div class="stat-val ` + dangerClass(report.Summary.RepositoryFileViolations) + `">` + strconv.Itoa(report.Summary.RepositoryFileViolations) + `</div></div>
  <div class="stat-card"><div>Tag Violations</div><div class="stat-val ` + dangerClass(report.Summary.ProtectedTagViolations) + `">` + strconv.Itoa(report.Summary.ProtectedTagViolations) + `</div></div>
  <div class="stat-card"><div>Deploy Key Violations</div><div class="stat-val ` + dangerClass(report.Summary.DeployKeyViolations) + `">` + strconv.Itoa(report.Summary.DeployKeyViolations) + `</div></div>
  <div class="stat-card"><div>Deploy Token Violations</div><div class="stat-val ` + dangerClass(report.Summary.DeployTokenViolations) + `">` + strconv.Itoa(report.Summary.DeployTokenViolations) + `</div></div>
  <div class="stat-card"><div>Access Token Violations</div><div class="stat-val ` + dangerClass(report.Summary.AccessTokenViolations) + `">` + strconv.Itoa(report.Summary.AccessTokenViolations) + `</div></div>
  <div class="stat-card"><div>Group Setting Violations</div><div class="stat-val ` + dangerClass(report.Summary.GroupSettingViolations) + `">` + strconv.Itoa(report.Summary.GroupSettingViolations) + `</div></div>
  <div class="stat-card"><div>Policy Drift Violations</div><div class="stat-val ` + dangerClass(report.Summary.PolicyDriftViolations) + `">` + strconv.Itoa(report.Summary.PolicyDriftViolations) + `</div></div>
  <div class="stat-card"><div>Instance User Violations</div><div class="stat-val ` + dangerClass(report.Summary.InstanceUserViolations) + `">` + strconv.Itoa(report.Summary.InstanceUserViolations) + `</div></div>
</div>
`)

	if report.IsIncomplete() {
		sb.WriteString("<h2>Audit Errors</h2>\n<p><b>This audit is incomplete.</b> " + strconv.Itoa(report.Summary.AuditErrorCount) +
			" check(s) failed. Findings from the failed modules are missing for these resources.</p>\n")
		sb.WriteString("<table>\n    <tr><th>Resource</th><th>Type</th><th>Module</th><th>Error</th></tr>\n")
		for _, e := range report.AuditErrors {
			res := html.EscapeString(audit.Label(e.Instance, e.ResourcePath))
			if isWebURL(e.ResourceWebURL) {
				res = `<a href="` + safeHref(e.ResourceWebURL) + `">` + res + `</a>`
			}
			sb.WriteString("    <tr><td>" + res + "</td><td>" + html.EscapeString(e.ResourceType) + "</td><td>" + html.EscapeString(e.Module) +
				"</td><td>" + html.EscapeString(e.Error) + "</td></tr>\n")
		}
		sb.WriteString("</table>\n")
	}

	if report.IsMultiInstance() {
		sb.WriteString("<h2>GitLab Instances</h2>\n<table>\n    <tr><th>Instance</th><th>API URL</th><th>Audited As</th><th>Projects</th><th>Violations</th><th>Status</th></tr>\n")
		for _, in := range report.Instances {
			sb.WriteString(fmt.Sprintf("    <tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%d</td><td>%s</td></tr>\n",
				html.EscapeString(in.Name), html.EscapeString(in.BaseURL), html.EscapeString(instanceIdentity(in)), in.ProjectsScanned, in.Violations, html.EscapeString(instanceStatus(in))))
		}
		sb.WriteString("</table>\n")
	}

	if report.LicenseAttestation != nil {
		att := report.LicenseAttestation
		capStr := fmt.Sprintf("%d Projects", att.MaxProjects)
		if att.MaxProjects == 0 {
			capStr = "Unlimited Projects"
		}
		verStr := att.GovernorVersion
		if verStr == "" {
			verStr = report.GovernorVersion
		}
		sb.WriteString(`<h2>Commercial Licensing & Statutory Attestation</h2>
<table>
  <thead>
    <tr><th>Attestation Property</th><th>Attestation Record</th></tr>
  </thead>
  <tbody>
    <tr><td><b>GitLab Fleet Governor Version</b></td><td>` + html.EscapeString(verStr) + `</td></tr>
    <tr><td><b>Governing License Model</b></td><td>` + html.EscapeString(att.LicenseModel) + `</td></tr>
    <tr><td><b>Entitlement Status</b></td><td>` + html.EscapeString(att.Status) + `</td></tr>
    <tr><td><b>Licensed Entity / Customer</b></td><td>` + html.EscapeString(att.LicensedTo) + `</td></tr>
    <tr><td><b>Subscription Tier</b></td><td>` + html.EscapeString(att.Tier) + `</td></tr>
    <tr><td><b>Fleet Capacity Limit</b></td><td>` + capStr + `</td></tr>
    <tr><td><b>Governed Projects in Audit</b></td><td>` + strconv.Itoa(att.DiscoveredProjects) + ` Projects</td></tr>
    <tr><td><b>Apache 2.0 Change Date</b></td><td>` + html.EscapeString(att.ChangeDate) + `</td></tr>
    <tr><td><b>Statutory Compliance Statement</b></td><td><i>` + html.EscapeString(att.AttestationStatement) + `</i></td></tr>
  </tbody>
</table>
`)
	}

	if len(report.UserAccessFindings) > 0 {
		sb.WriteString(`<h2>Human User Access & Expiration Audit</h2>
<table>
  <thead>
    <tr><th>Project</th><th>State</th><th>Username</th><th>Role</th><th>Expiration</th><th>Status</th><th>Details</th><th>Remediation</th></tr>
  </thead>
  <tbody>`)
		for _, f := range report.UserAccessFindings {
			exp := "Indefinite"
			if f.HasExpiration {
				exp = f.ExpiresAt
			}
			sb.WriteString(fmt.Sprintf(`<tr>
  <td><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></td>
  <td>%s</td>
  <td>@%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
</tr>`, safeHref(f.ProjectWebURL), html.EscapeString(audit.Label(f.Instance, f.ProjectPath)), html.EscapeString(f.ProjectStatus), html.EscapeString(f.Username), html.EscapeString(f.AccessRoleName), html.EscapeString(exp), htmlBadge(f.Severity), html.EscapeString(f.Details), html.EscapeString(f.Remediation)))
		}
		sb.WriteString(`</tbody></table>`)
	}

	if len(report.BotAccessFindings) > 0 {
		sb.WriteString(`<h2>Bots & Service Accounts Audit</h2>
<table>
  <thead>
    <tr><th>Project</th><th>State</th><th>Bot / Account</th><th>Role</th><th>Expiration</th><th>Status</th><th>Details</th><th>Remediation</th></tr>
  </thead>
  <tbody>`)
		for _, f := range report.BotAccessFindings {
			exp := "Indefinite"
			if f.HasExpiration {
				exp = f.ExpiresAt
			}
			sb.WriteString(fmt.Sprintf(`<tr>
  <td><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></td>
  <td>%s</td>
  <td>@%s (%s)</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
</tr>`, safeHref(f.ProjectWebURL), html.EscapeString(audit.Label(f.Instance, f.ProjectPath)), html.EscapeString(f.ProjectStatus), html.EscapeString(f.Username), html.EscapeString(f.Name), html.EscapeString(f.AccessRoleName), html.EscapeString(exp), htmlBadge(f.Severity), html.EscapeString(f.Details), html.EscapeString(f.Remediation)))
		}
		sb.WriteString(`</tbody></table>`)
	}

	if len(report.ProtectedBranchFindings) > 0 {
		sb.WriteString(`<h2>Protected Branches Compliance Audit</h2>
<table>
  <thead>
    <tr><th>Project</th><th>State</th><th>Branch</th><th>Force Push</th><th>Code Owner</th><th>Push Access</th><th>Status</th><th>Details</th><th>Remediation</th></tr>
  </thead>
  <tbody>`)
		for _, f := range report.ProtectedBranchFindings {
			fp := "No"
			if f.AllowForcePush {
				fp = "<b>YES</b>"
			}
			co := "Yes"
			if !f.CodeOwnerApprovalRequired {
				co = "<b>NO</b>"
			}
			sb.WriteString(fmt.Sprintf(`<tr>
  <td><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></td>
  <td>%s</td>
  <td><code>%s</code></td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
</tr>`, safeHref(f.ProjectWebURL), html.EscapeString(audit.Label(f.Instance, f.ProjectPath)), html.EscapeString(f.ProjectStatus), html.EscapeString(f.BranchName), fp, co, html.EscapeString(f.PushAccessLevelsSummary), htmlBadge(f.Severity), html.EscapeString(f.Details), html.EscapeString(f.Remediation)))
		}
		sb.WriteString(`</tbody></table>`)
	}

	if len(report.ProtectedEnvFindings) > 0 {
		sb.WriteString(`<h2>Protected Environments Deployment Audit</h2>
<table>
  <thead>
    <tr><th>Project</th><th>State</th><th>Environment</th><th>Production?</th><th>Approvals Required</th><th>Deploy Access</th><th>Status</th><th>Details</th><th>Remediation</th></tr>
  </thead>
  <tbody>`)
		for _, f := range report.ProtectedEnvFindings {
			prod := "No"
			if f.IsProduction {
				prod = "<b>Yes</b>"
			}
			sb.WriteString(fmt.Sprintf(`<tr>
  <td><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></td>
  <td>%s</td>
  <td><code>%s</code></td>
  <td>%s</td>
  <td>%d</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
</tr>`, safeHref(f.ProjectWebURL), html.EscapeString(audit.Label(f.Instance, f.ProjectPath)), html.EscapeString(f.ProjectStatus), html.EscapeString(f.EnvironmentName), prod, f.RequiredApprovalCount, html.EscapeString(f.DeployAccessLevelsSummary), htmlBadge(f.Severity), html.EscapeString(f.Details), html.EscapeString(f.Remediation)))
		}
		sb.WriteString(`</tbody></table>`)
	}

	if len(report.PipelineRetentionFindings) > 0 {
		sb.WriteString(`<h2>Pipeline Retention & Cleanup Audit</h2>
<table>
  <thead>
    <tr><th>Project</th><th>State</th><th>Retention Policy</th><th>Stale Pipelines</th><th>Oldest Pipeline</th><th>Status</th><th>Details</th><th>Remediation</th></tr>
  </thead>
  <tbody>`)
		for _, f := range report.PipelineRetentionFindings {
			policy := "Disabled (0s)"
			if f.HasRetentionConfigured {
				policy = fmt.Sprintf("%dd (%ds)", f.RetentionDays, f.RetentionSeconds)
			}
			oldest := "-"
			if f.OldestPipelineID > 0 {
				oldest = fmt.Sprintf("#%d (%dd old)", f.OldestPipelineID, f.OldestPipelineAgeDays)
			}
			sb.WriteString(fmt.Sprintf(`<tr>
  <td><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></td>
  <td>%s</td>
  <td>%s</td>
  <td>%d</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
</tr>`, safeHref(f.ProjectWebURL), html.EscapeString(audit.Label(f.Instance, f.ProjectPath)), html.EscapeString(f.ProjectStatus), html.EscapeString(policy), f.StalePipelinesCount, html.EscapeString(oldest), htmlBadge(f.Severity), html.EscapeString(f.Details), html.EscapeString(f.Remediation)))
		}
		sb.WriteString(`</tbody></table>`)
	}

	if len(report.RepositoryFileFindings) > 0 {
		sb.WriteString(`<h2>Repository Files Compliance Audit</h2>
<table>
  <thead>
    <tr><th>Project</th><th>State</th><th>File Path</th><th>Branch</th><th>Status</th><th>Violation Type</th><th>Details</th><th>Remediation</th></tr>
  </thead>
  <tbody>`)
		for _, f := range report.RepositoryFileFindings {
			sb.WriteString(fmt.Sprintf(`<tr>
  <td><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></td>
  <td>%s</td>
  <td><code>%s</code></td>
  <td><code>%s</code></td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
</tr>`, safeHref(f.ProjectWebURL), html.EscapeString(audit.Label(f.Instance, f.ProjectPath)), html.EscapeString(f.ProjectStatus), html.EscapeString(f.FilePath), html.EscapeString(f.TargetBranch), htmlBadge(f.Severity), html.EscapeString(f.ViolationType), html.EscapeString(f.Details), html.EscapeString(f.Remediation)))
		}
		sb.WriteString(`</tbody></table>`)
	}

	if len(report.ProtectedTagFindings) > 0 {
		sb.WriteString(`<h2>Protected Tags Compliance Audit</h2>
<table>
  <thead>
    <tr><th>Project</th><th>State</th><th>Tag Pattern</th><th>Protected?</th><th>Create Access</th><th>Status</th><th>Details</th><th>Remediation</th></tr>
  </thead>
  <tbody>`)
		for _, f := range report.ProtectedTagFindings {
			isProt := "No"
			if f.IsProtected {
				isProt = "Yes"
			}
			sb.WriteString(fmt.Sprintf(`<tr>
  <td><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></td>
  <td>%s</td>
  <td><code>%s</code></td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
</tr>`, safeHref(f.ProjectWebURL), html.EscapeString(audit.Label(f.Instance, f.ProjectPath)), html.EscapeString(f.ProjectStatus), html.EscapeString(f.TagNamePattern), html.EscapeString(isProt), html.EscapeString(f.CreateAccessLevelsSummary), htmlBadge(f.Severity), html.EscapeString(f.Details), html.EscapeString(f.Remediation)))
		}
		sb.WriteString(`</tbody></table>`)
	}

	htmlTable := func(title string, headers []string, rows [][]string) {
		if len(rows) == 0 {
			return
		}
		sb.WriteString("<h2>" + html.EscapeString(title) + "</h2>\n<table>\n  <thead>\n    <tr>")
		for _, h := range headers {
			sb.WriteString("<th>" + html.EscapeString(h) + "</th>")
		}
		sb.WriteString("</tr>\n  </thead>\n  <tbody>")
		for _, r := range rows {
			sb.WriteString("\n<tr>")
			for _, cell := range r {
				sb.WriteString("<td>" + cell + "</td>")
			}
			sb.WriteString("</tr>")
		}
		sb.WriteString(`</tbody></table>`)
	}
	link := func(url, text string) string {
		return fmt.Sprintf(`<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>`, safeHref(url), html.EscapeString(text))
	}
	esc := html.EscapeString

	var keyRows [][]string
	for _, f := range report.DeployKeyFindings {
		access := "Read-only"
		if f.CanPush {
			access = "<b>Read-write</b>"
		}
		keyRows = append(keyRows, []string{link(f.ProjectWebURL, audit.Label(f.Instance, f.ProjectPath)), esc(f.ProjectStatus), esc(f.KeyTitle), access, strconv.Itoa(f.AgeDays), htmlBadge(f.Severity), esc(f.Details), esc(f.Remediation)})
	}
	htmlTable("Deploy Keys Audit", []string{"Project", "State", "Key", "Access", "Age (days)", "Status", "Details", "Remediation"}, keyRows)

	var tokenRows [][]string
	for _, f := range report.DeployTokenFindings {
		expires := f.ExpiresAt
		if expires == "" {
			expires = "Never"
		}
		tokenRows = append(tokenRows, []string{link(f.OwnerWebURL, audit.Label(f.Instance, f.OwnerPath)), esc(f.OwnerType), esc(f.TokenName), esc(strings.Join(f.Scopes, ", ")), esc(expires), htmlBadge(f.Severity), esc(f.Details), esc(f.Remediation)})
	}
	htmlTable("Deploy Tokens Audit", []string{"Owner", "Type", "Token", "Scopes", "Expires", "Status", "Details", "Remediation"}, tokenRows)

	var accessRows [][]string
	for _, f := range report.AccessTokenFindings {
		accessRows = append(accessRows, []string{link(accessTokenURL(f), audit.Label(f.Instance, f.Owner())), esc(f.TokenType), esc(f.TokenName), esc(strings.Join(f.Scopes, ", ")), esc(orNever(f.LastUsedAt)), esc(orNever(f.ExpiresAt)), htmlBadge(f.Severity), esc(f.Details), esc(f.Remediation)})
	}
	for _, sk := range report.AccessTokensNotChecked {
		accessRows = append(accessRows, []string{esc(sk.Instance), esc(sk.TokenType), "", "", "", "", "NOT CHECKED", esc(sk.Reason), ""})
	}
	htmlTable("Access Tokens Audit", []string{"Owner", "Type", "Token", "Scopes", "Last Used", "Expires", "Status", "Details", "Remediation"}, accessRows)

	var groupRows [][]string
	for _, f := range report.GroupSettingFindings {
		groupRows = append(groupRows, []string{link(f.GroupWebURL, audit.Label(f.Instance, f.GroupPath)), esc(f.Visibility), yesNo(f.RequireTwoFactorAuth), esc(f.ProjectCreationLevel), htmlBadge(f.Severity), esc(f.Details), esc(f.Remediation)})
	}
	htmlTable("Group Settings Audit", []string{"Group", "Visibility", "2FA Required", "Project Creation", "Status", "Details", "Remediation"}, groupRows)

	var driftRows [][]string
	for _, f := range report.PolicyDriftFindings {
		driftRows = append(driftRows, []string{link(f.ResourceWebURL, audit.Label(f.Instance, f.ResourcePath)), esc(f.ResourceType), esc(f.Section), htmlBadge(f.Severity), esc(f.Details), esc(f.Remediation)})
	}
	for _, sk := range report.PolicyDriftNotChecked {
		driftRows = append(driftRows, []string{esc(sk.Instance), "", esc(sk.Section), "NOT CHECKED", esc(sk.Reason), ""})
	}
	htmlTable("Policy Drift Audit", []string{"Resource", "Type", "Section", "Status", "Details", "Remediation"}, driftRows)

	var instanceUserRows [][]string
	for _, f := range report.InstanceUserFindings {
		instanceUserRows = append(instanceUserRows, []string{link(f.WebURL, "@"+audit.Label(f.Instance, f.Username)), esc(f.Name), esc(f.Roles()), esc(f.TwoFactorLabel()), esc(f.AccountType), esc(f.LastActivityOn), htmlBadge(f.Severity), esc(f.Details), esc(f.Remediation)})
	}
	for _, sk := range report.ModulesNotChecked {
		instanceUserRows = append(instanceUserRows, []string{esc(audit.Label(sk.Instance, sk.Module)), "", "", "", "", "", "NOT CHECKED", esc(sk.Reason), ""})
	}
	htmlTable("Instance Users Audit", []string{"User", "Name", "Roles", "2FA", "Account Type", "Last Activity", "Status", "Details", "Remediation"}, instanceUserRows)

	sb.WriteString(`</div></body></html>`)
	_, err := io.WriteString(out, sb.String())
	return err
}

func exportTable(report *audit.AuditReport, out io.Writer) error {
	var sb strings.Builder
	sb.WriteString("\n================================================================================\n")
	sb.WriteString("                  GITLAB FLEET COMPLIANCE & SECURITY AUDIT\n")
	sb.WriteString("================================================================================\n")
	verStr := report.GovernorVersion
	if verStr == "" {
		verStr = "dev"
	}
	sb.WriteString(fmt.Sprintf("Governor Version: %s\n", verStr))
	sb.WriteString(fmt.Sprintf("Scan Completed : %s (Duration: %s)\n", report.GeneratedAt.UTC().Format(time.RFC1123), report.DurationString))
	sb.WriteString(fmt.Sprintf("Audited By     : %s\n", report.InitiatorDescription()))
	if report.Summary.PendingDeletionProjectsCount > 0 {
		sb.WriteString(fmt.Sprintf("Projects       : Scanned: %d (Active: %d, Archived: %d, Pending Deletion: %d) | Compliant: %d | Non-Compliant: %d\n",
			report.Summary.TotalProjectsScanned, report.Summary.ActiveProjectsCount, report.Summary.ArchivedProjectsCount, report.Summary.PendingDeletionProjectsCount, report.Summary.CompliantProjectsCount, report.Summary.NonCompliantProjectsCount))
	} else {
		sb.WriteString(fmt.Sprintf("Projects       : Scanned: %d (Active: %d, Archived: %d) | Compliant: %d | Non-Compliant: %d\n",
			report.Summary.TotalProjectsScanned, report.Summary.ActiveProjectsCount, report.Summary.ArchivedProjectsCount, report.Summary.CompliantProjectsCount, report.Summary.NonCompliantProjectsCount))
	}
	sb.WriteString(fmt.Sprintf("Violations     : Total: %d (Critical: %d, High: %d, Medium: %d, Low: %d)\n",
		report.Summary.TotalViolations, report.Summary.CriticalSeverityCount, report.Summary.HighSeverityCount, report.Summary.MediumSeverityCount, report.Summary.LowSeverityCount))
	sb.WriteString(fmt.Sprintf("Account Types  : Human Violations: %d | Bot/Service Account Violations: %d\n",
		report.Summary.HumanUserViolations, report.Summary.BotUserViolations))
	sb.WriteString(fmt.Sprintf("Pipeline Audit : Retention & Cleanup Violations: %d\n",
		report.Summary.PipelineRetentionViolations))
	sb.WriteString(fmt.Sprintf("Repository Files: File & CODEOWNERS Violations: %d\n",
		report.Summary.RepositoryFileViolations))
	sb.WriteString(fmt.Sprintf("Protected Tags : Protected Tag Violations: %d\n",
		report.Summary.ProtectedTagViolations))
	sb.WriteString(fmt.Sprintf("Deploy Creds   : Deploy Key Violations: %d | Deploy Token Violations: %d\n",
		report.Summary.DeployKeyViolations, report.Summary.DeployTokenViolations))
	sb.WriteString(fmt.Sprintf("Access Tokens  : Access Token Violations: %d\n", report.Summary.AccessTokenViolations))
	sb.WriteString(fmt.Sprintf("Group Settings : Group Setting Violations: %d (%d groups)\n",
		report.Summary.GroupSettingViolations, report.Summary.TotalGroupsScanned))
	sb.WriteString(fmt.Sprintf("Policy Drift   : Policy Drift Violations: %d\n", report.Summary.PolicyDriftViolations))
	sb.WriteString(fmt.Sprintf("Instance Users : Instance User Violations: %d (Admins: %d, External: %d, Without 2FA: %d)\n",
		report.Summary.InstanceUserViolations, report.Summary.InstanceAdminsCount, report.Summary.ExternalUsersCount, report.Summary.UsersWithoutTwoFactorCount))
	if report.IsIncomplete() {
		sb.WriteString(fmt.Sprintf("INCOMPLETE     : %d check(s) failed on %d project(s) and %d group(s); their findings are missing\n",
			report.Summary.AuditErrorCount, report.Summary.IncompleteProjectsCount, report.Summary.IncompleteGroupsCount))
	}
	if report.LicenseAttestation != nil {
		att := report.LicenseAttestation
		sb.WriteString(fmt.Sprintf("Licensing      : %s (Tier: %s) | Status: %s | Licensed To: %s\n", att.LicenseModel, att.Tier, att.Status, att.LicensedTo))
		sb.WriteString(fmt.Sprintf("Attestation    : %s\n", att.AttestationStatement))
	}
	if report.IsMultiInstance() {
		for _, in := range report.Instances {
			sb.WriteString(fmt.Sprintf("Instance       : %-16s %d projects, %d violations, %s (%s)\n",
				in.Name, in.ProjectsScanned, in.Violations, instanceStatus(in), in.BaseURL))
		}
	}
	sb.WriteString("================================================================================\n\n")

	if len(report.UserAccessFindings) > 0 {
		sb.WriteString("[HUMAN USER ACCESS & EXPIRATION FINDINGS]\n")
		sb.WriteString(fmt.Sprintf("%-28s %-16s %-16s %-12s %-10s %s\n", "PROJECT", "USER", "ROLE", "EXPIRATION", "STATUS", "DETAILS"))
		sb.WriteString(strings.Repeat("-", 105) + "\n")
		for _, f := range report.UserAccessFindings {
			exp := "Indefinite"
			if f.HasExpiration {
				exp = f.ExpiresAt
			}
			sb.WriteString(fmt.Sprintf("%-28s %-16s %-16s %-12s %-10s %s\n",
				truncate(audit.Label(f.Instance, f.ProjectPath), 27),
				truncate("@"+f.Username, 15),
				truncate(f.AccessRoleName, 15),
				truncate(exp, 11),
				f.Severity,
				truncate(f.Details, 40),
			))
		}
		sb.WriteString("\n")
	}

	if len(report.BotAccessFindings) > 0 {
		sb.WriteString("[BOTS & SERVICE ACCOUNTS ACCESS FINDINGS]\n")
		sb.WriteString(fmt.Sprintf("%-28s %-16s %-16s %-12s %-10s %s\n", "PROJECT", "BOT / ACCOUNT", "ROLE", "EXPIRATION", "STATUS", "DETAILS"))
		sb.WriteString(strings.Repeat("-", 105) + "\n")
		for _, f := range report.BotAccessFindings {
			exp := "Indefinite"
			if f.HasExpiration {
				exp = f.ExpiresAt
			}
			sb.WriteString(fmt.Sprintf("%-28s %-16s %-16s %-12s %-10s %s\n",
				truncate(audit.Label(f.Instance, f.ProjectPath), 27),
				truncate("@"+f.Username, 15),
				truncate(f.AccessRoleName, 15),
				truncate(exp, 11),
				f.Severity,
				truncate(f.Details, 40),
			))
		}
		sb.WriteString("\n")
	}

	if len(report.ProtectedBranchFindings) > 0 {
		sb.WriteString("[PROTECTED BRANCHES FINDINGS]\n")
		sb.WriteString(fmt.Sprintf("%-28s %-16s %-12s %-12s %-10s %s\n", "PROJECT", "BRANCH", "FORCE PUSH", "CODE OWNER", "STATUS", "DETAILS"))
		sb.WriteString(strings.Repeat("-", 105) + "\n")
		for _, f := range report.ProtectedBranchFindings {
			fp := "No"
			if f.AllowForcePush {
				fp = "YES"
			}
			co := "Yes"
			if !f.CodeOwnerApprovalRequired {
				co = "NO"
			}
			sb.WriteString(fmt.Sprintf("%-28s %-16s %-12s %-12s %-10s %s\n",
				truncate(audit.Label(f.Instance, f.ProjectPath), 27),
				truncate(f.BranchName, 15),
				fp,
				co,
				f.Severity,
				truncate(f.Details, 40),
			))
		}
		sb.WriteString("\n")
	}

	if len(report.ProtectedEnvFindings) > 0 {
		sb.WriteString("[PROTECTED ENVIRONMENTS FINDINGS]\n")
		sb.WriteString(fmt.Sprintf("%-28s %-16s %-12s %-12s %-10s %s\n", "PROJECT", "ENVIRONMENT", "PROD?", "APPROVALS", "STATUS", "DETAILS"))
		sb.WriteString(strings.Repeat("-", 105) + "\n")
		for _, f := range report.ProtectedEnvFindings {
			prod := "No"
			if f.IsProduction {
				prod = "Yes"
			}
			sb.WriteString(fmt.Sprintf("%-28s %-16s %-12s %-12d %-10s %s\n",
				truncate(audit.Label(f.Instance, f.ProjectPath), 27),
				truncate(f.EnvironmentName, 15),
				prod,
				f.RequiredApprovalCount,
				f.Severity,
				truncate(f.Details, 40),
			))
		}
		sb.WriteString("\n")
	}

	if len(report.PipelineRetentionFindings) > 0 {
		sb.WriteString("[PIPELINE RETENTION & CLEANUP FINDINGS]\n")
		sb.WriteString(fmt.Sprintf("%-28s %-16s %-12s %-16s %-10s %s\n", "PROJECT", "RETENTION", "STALE COUNT", "OLDEST PIPELINE", "STATUS", "DETAILS"))
		sb.WriteString(strings.Repeat("-", 105) + "\n")
		for _, f := range report.PipelineRetentionFindings {
			retStr := "Disabled"
			if f.HasRetentionConfigured {
				retStr = fmt.Sprintf("%dd", f.RetentionDays)
			}
			oldest := "-"
			if f.OldestPipelineID > 0 {
				oldest = fmt.Sprintf("#%d (%dd)", f.OldestPipelineID, f.OldestPipelineAgeDays)
			}
			sb.WriteString(fmt.Sprintf("%-28s %-16s %-12s %-16s %-10s %s\n",
				truncate(audit.Label(f.Instance, f.ProjectPath), 27),
				truncate(retStr, 15),
				truncate(strconv.Itoa(f.StalePipelinesCount), 11),
				truncate(oldest, 15),
				f.Severity,
				truncate(f.Details, 40),
			))
		}
		sb.WriteString("\n")
	}

	if len(report.RepositoryFileFindings) > 0 {
		sb.WriteString("[REPOSITORY FILES FINDINGS]\n")
		sb.WriteString(fmt.Sprintf("%-28s %-20s %-12s %-10s %s\n", "PROJECT", "FILE", "BRANCH", "STATUS", "DETAILS"))
		sb.WriteString(strings.Repeat("-", 105) + "\n")
		for _, f := range report.RepositoryFileFindings {
			sb.WriteString(fmt.Sprintf("%-28s %-20s %-12s %-10s %s\n",
				truncate(audit.Label(f.Instance, f.ProjectPath), 27),
				truncate(f.FilePath, 19),
				truncate(f.TargetBranch, 11),
				f.Severity,
				truncate(f.Details, 40),
			))
		}
		sb.WriteString("\n")
	}

	if len(report.ProtectedTagFindings) > 0 {
		sb.WriteString("[PROTECTED TAGS FINDINGS]\n")
		sb.WriteString(fmt.Sprintf("%-28s %-20s %-12s %-10s %s\n", "PROJECT", "TAG PATTERN", "PROTECTED?", "STATUS", "DETAILS"))
		sb.WriteString(strings.Repeat("-", 105) + "\n")
		for _, f := range report.ProtectedTagFindings {
			isProt := "No"
			if f.IsProtected {
				isProt = "Yes"
			}
			sb.WriteString(fmt.Sprintf("%-28s %-20s %-12s %-10s %s\n",
				truncate(audit.Label(f.Instance, f.ProjectPath), 27),
				truncate(f.TagNamePattern, 19),
				truncate(isProt, 11),
				f.Severity,
				truncate(f.Details, 40),
			))
		}
		sb.WriteString("\n")
	}

	tableSection := func(title string, header [4]string, rows [][4]string, sev []audit.Severity) {
		if len(rows) == 0 {
			return
		}
		sb.WriteString("[" + title + "]\n")
		sb.WriteString(fmt.Sprintf("%-28s %-20s %-12s %-10s %s\n", header[0], header[1], header[2], "STATUS", header[3]))
		sb.WriteString(strings.Repeat("-", 105) + "\n")
		for i, r := range rows {
			sb.WriteString(fmt.Sprintf("%-28s %-20s %-12s %-10s %s\n", truncate(r[0], 27), truncate(r[1], 19), truncate(r[2], 11), sev[i], truncate(r[3], 40)))
		}
		sb.WriteString("\n")
	}
	var rows [][4]string
	var sevs []audit.Severity
	for _, f := range report.DeployKeyFindings {
		access := "read-only"
		if f.CanPush {
			access = "read-write"
		}
		rows = append(rows, [4]string{audit.Label(f.Instance, f.ProjectPath), f.KeyTitle, access, f.Details})
		sevs = append(sevs, f.Severity)
	}
	tableSection("DEPLOY KEYS FINDINGS", [4]string{"PROJECT", "KEY", "ACCESS", "DETAILS"}, rows, sevs)
	rows, sevs = nil, nil
	for _, f := range report.DeployTokenFindings {
		rows = append(rows, [4]string{audit.Label(f.Instance, f.OwnerPath), f.TokenName, f.OwnerType, f.Details})
		sevs = append(sevs, f.Severity)
	}
	tableSection("DEPLOY TOKENS FINDINGS", [4]string{"OWNER", "TOKEN", "TYPE", "DETAILS"}, rows, sevs)
	rows, sevs = nil, nil
	for _, f := range report.AccessTokenFindings {
		rows = append(rows, [4]string{audit.Label(f.Instance, f.Owner()), f.TokenName, f.TokenType, f.Details})
		sevs = append(sevs, f.Severity)
	}
	tableSection("ACCESS TOKENS FINDINGS", [4]string{"OWNER", "TOKEN", "TYPE", "DETAILS"}, rows, sevs)
	for _, sk := range report.AccessTokensNotChecked {
		sb.WriteString(fmt.Sprintf("Access tokens not checked: %s (%s)\n", audit.Label(sk.Instance, sk.TokenType), sk.Reason))
	}
	rows, sevs = nil, nil
	for _, f := range report.GroupSettingFindings {
		rows = append(rows, [4]string{audit.Label(f.Instance, f.GroupPath), f.Visibility, "2FA " + yesNo(f.RequireTwoFactorAuth), f.Details})
		sevs = append(sevs, f.Severity)
	}
	tableSection("GROUP SETTINGS FINDINGS", [4]string{"GROUP", "VISIBILITY", "2FA", "DETAILS"}, rows, sevs)
	// Only drift and checks that failed; PASS rows are in the other formats.
	rows, sevs = nil, nil
	for _, f := range report.PolicyDriftFindings {
		if f.Severity == audit.SeverityPass {
			continue
		}
		rows = append(rows, [4]string{audit.Label(f.Instance, f.ResourcePath), f.Section, f.ResourceType, f.Details})
		sevs = append(sevs, f.Severity)
	}
	tableSection("POLICY DRIFT FINDINGS", [4]string{"RESOURCE", "SECTION", "TYPE", "DETAILS"}, rows, sevs)
	for _, sk := range report.PolicyDriftNotChecked {
		sb.WriteString(fmt.Sprintf("Policy drift not checked: %s (%s)\n", audit.Label(sk.Instance, sk.Section), sk.Reason))
	}
	rows, sevs = nil, nil
	for _, f := range report.InstanceUserFindings {
		rows = append(rows, [4]string{"@" + audit.Label(f.Instance, f.Username), f.Roles(), "2FA " + f.TwoFactorLabel(), f.Details})
		sevs = append(sevs, f.Severity)
	}
	tableSection("INSTANCE USERS FINDINGS", [4]string{"USER", "ROLES", "2FA", "DETAILS"}, rows, sevs)
	for _, sk := range report.ModulesNotChecked {
		sb.WriteString(fmt.Sprintf("%s not checked: %s\n", audit.Label(sk.Instance, sk.Module), sk.Reason))
	}
	if report.IsIncomplete() {
		sb.WriteString("\n[AUDIT ERRORS - FINDINGS MISSING]\n")
		sb.WriteString(fmt.Sprintf("%-36s %-8s %-24s %s\n", "RESOURCE", "TYPE", "MODULE", "ERROR"))
		sb.WriteString(strings.Repeat("-", 105) + "\n")
		for _, e := range report.AuditErrors {
			sb.WriteString(fmt.Sprintf("%-36s %-8s %-24s %s\n",
				truncate(audit.Label(e.Instance, e.ResourcePath), 35), e.ResourceType, e.Module, truncate(e.Error, 80)))
		}
	}

	_, err := io.WriteString(out, sb.String())
	return err
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func formatBadge(s audit.Severity) string {
	switch s {
	case audit.SeverityCritical:
		return "🔴 `CRITICAL`"
	case audit.SeverityHigh:
		return "🟠 `HIGH`"
	case audit.SeverityMedium:
		return "🟡 `MEDIUM`"
	case audit.SeverityLow:
		return "🔵 `LOW`"
	case audit.SeverityPass:
		return "🟢 `PASS`"
	default:
		return fmt.Sprintf("`%s`", s)
	}
}

func htmlBadge(s audit.Severity) string {
	switch s {
	case audit.SeverityCritical:
		return `<span class="badge badge-critical">Critical</span>`
	case audit.SeverityHigh:
		return `<span class="badge badge-high">High</span>`
	case audit.SeverityMedium:
		return `<span class="badge badge-medium">Medium</span>`
	case audit.SeverityLow:
		return `<span class="badge badge-low">Low</span>`
	case audit.SeverityPass:
		return `<span class="badge badge-pass">Pass</span>`
	default:
		return html.EscapeString(string(s))
	}
}

func dangerClass(count int) string {
	if count > 0 {
		return "stat-val-danger"
	}
	return ""
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.ReplaceAll(s, "\n", " ")
}

func instanceStatus(in audit.InstanceAudit) string {
	if in.Error != "" {
		return "FAILED: " + in.Error
	}
	if in.AuditErrors > 0 {
		return fmt.Sprintf("INCOMPLETE: %d failed check(s)", in.AuditErrors)
	}
	return "OK"
}

func instanceIdentity(in audit.InstanceAudit) string {
	if in.AuthenticatedUser == nil {
		return ""
	}
	return "@" + in.AuthenticatedUser.Username
}

// isWebURL reports whether u is an absolute http(s) URL, the only kind the
// reports turn into links.
func isWebURL(u string) bool {
	parsed, err := url.Parse(strings.TrimSpace(u))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

// csvSafe stops spreadsheet applications from treating a cell as a formula
// (CSV injection): a value starting with =, +, -, @, tab or carriage return
// gets a leading apostrophe.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '@', '\t', '\r':
		return "'" + v
	case '-':
		if len(v) > 1 {
			return "'" + v
		}
	}
	return v
}

// mdURL returns u for a Markdown link target when it is an http(s) URL
// without characters that would end the link early, and "#" otherwise.
func mdURL(u string) string {
	u = strings.TrimSpace(u)
	if !isWebURL(u) || strings.ContainsAny(u, "()<> ") {
		return "#"
	}
	return u
}

// safeHref returns u escaped for an href attribute when it is an http(s)
// URL, and "#" otherwise, so a javascript: or data: URL from the GitLab API
// can't become a live link in the report.
func safeHref(u string) string {
	if !isWebURL(u) {
		return "#"
	}
	return html.EscapeString(strings.TrimSpace(u))
}

// accessTokenURL links an access token finding to its project, group or user.
func accessTokenURL(f audit.AccessTokenFinding) string {
	if f.TokenType == audit.AccessTokenPersonal {
		return f.UserWebURL
	}
	return f.ResourceWebURL
}

// accessTokenOwnerID is the project or group ID, or the user ID of a
// personal token.
func accessTokenOwnerID(f audit.AccessTokenFinding) int64 {
	if f.TokenType == audit.AccessTokenPersonal {
		return f.UserID
	}
	return f.ResourceID
}

func orNever(s string) string {
	if s == "" {
		return "Never"
	}
	return s
}
