package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/xuri/excelize/v2"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
)

// XLSXReportGenerator encapsulates Excel document construction and styling.
type XLSXReportGenerator struct {
	file *excelize.File

	// Shared Cell Styles
	headerStyle     int
	subHeaderStyle  int
	sectionStyle    int
	metricKeyStyle  int
	metricValStyle  int
	dataCellStyle   int
	centerCellStyle int
	hyperlinkStyle  int
	passStatusStyle int
	highStatusStyle int
	medStatusStyle  int
	warnStatusStyle int
	cardHeaderStyle int
	cardValStyle    int
	cardDangerStyle int

	// multi adds an Instance column to every findings sheet (multi-instance audits).
	multi bool

	// mergeProjectCells merges the project columns across each project's
	// rows instead of repeating them on every row.
	mergeProjectCells bool

	// activeModules holds the modules the audit ran, to explain empty sheets.
	activeModules map[string]bool

	// noteStyle styles the line that explains an empty sheet.
	noteStyle int
}

// XLSXOptions controls the layout of the Excel workbook.
type XLSXOptions struct {
	// MergeProjectCells merges the Project ID, Name, State and URL cells
	// across each project's rows. Merged cells look tidy but break sorting
	// and filtering, so by default every row carries its project.
	MergeProjectCells bool
}

// GenerateXLSX writes a multi-sheet Excel compliance audit report to w.
func GenerateXLSX(report *audit.AuditReport, w io.Writer, opts ...XLSXOptions) error {
	if report == nil {
		return fmt.Errorf("audit report cannot be nil")
	}

	gen := &XLSXReportGenerator{
		file:          excelize.NewFile(),
		multi:         report.IsMultiInstance(),
		activeModules: make(map[string]bool),
	}
	for _, o := range opts {
		gen.mergeProjectCells = gen.mergeProjectCells || o.MergeProjectCells
	}
	for _, m := range report.ActiveModules {
		gen.activeModules[m] = true
	}
	defer func() { _ = gen.file.Close() }()

	if err := gen.initStyles(); err != nil {
		return fmt.Errorf("failed to initialize excel styles: %w", err)
	}

	// 1. Executive Summary Sheet
	if err := gen.buildExecutiveSummarySheet(report); err != nil {
		return fmt.Errorf("failed to build executive summary sheet: %w", err)
	}

	// 1a. Audit Errors Sheet (only when some checks failed)
	if err := gen.buildAuditErrorsSheet(report); err != nil {
		return fmt.Errorf("failed to build audit errors sheet: %w", err)
	}

	// 1b. GitLab Instances Sheet (multi-instance audits only)
	if gen.multi {
		if err := gen.buildInstancesSheet(report); err != nil {
			return fmt.Errorf("failed to build instances sheet: %w", err)
		}
	}

	// 2. User Access Sheet (Humans)
	if err := gen.buildUserAccessSheet(report); err != nil {
		return fmt.Errorf("failed to build user access sheet: %w", err)
	}

	// 3. Bots & Service Accounts Sheet
	if err := gen.buildBotAccessSheet(report); err != nil {
		return fmt.Errorf("failed to build bots & service accounts sheet: %w", err)
	}

	// 4. Protected Branch Access Sheet
	if err := gen.buildProtectedBranchesSheet(report); err != nil {
		return fmt.Errorf("failed to build protected branches sheet: %w", err)
	}

	// 5. Protected Environments Access Sheet
	if err := gen.buildProtectedEnvironmentsSheet(report); err != nil {
		return fmt.Errorf("failed to build protected environments sheet: %w", err)
	}

	// 6. Pipeline Retention Sheet
	if err := gen.buildPipelineRetentionSheet(report); err != nil {
		return fmt.Errorf("failed to build pipeline retention sheet: %w", err)
	}

	// 7. Repository Files Sheet
	if err := gen.buildRepositoryFilesSheet(report); err != nil {
		return fmt.Errorf("failed to build repository files sheet: %w", err)
	}

	// 8. Protected Tags Sheet
	if err := gen.buildProtectedTagsSheet(report); err != nil {
		return fmt.Errorf("failed to build protected tags sheet: %w", err)
	}

	// 8b. Deploy Keys, Deploy Tokens and Group Settings Sheets
	if err := gen.buildCredentialAndGroupSheets(report); err != nil {
		return fmt.Errorf("failed to build deploy credential and group settings sheets: %w", err)
	}

	// 8c. Policy Drift Sheet
	if err := gen.buildPolicyDriftSheet(report); err != nil {
		return fmt.Errorf("failed to build policy drift sheet: %w", err)
	}

	// 8d. Instance Users Sheet
	if err := gen.buildInstanceUsersSheet(report); err != nil {
		return fmt.Errorf("failed to build instance users sheet: %w", err)
	}

	// 9. User Directory Sheet
	if err := gen.buildUserDirectorySheet(report); err != nil {
		return fmt.Errorf("failed to build user directory sheet: %w", err)
	}

	// Remove default "Sheet1" created by excelize
	_ = gen.file.DeleteSheet("Sheet1")

	// Set active sheet to Executive Summary
	idx, err := gen.file.GetSheetIndex("Executive Summary")
	if err == nil && idx >= 0 {
		gen.file.SetActiveSheet(idx)
	}

	if _, err := gen.file.WriteTo(w); err != nil {
		return fmt.Errorf("failed to write excel workbook to output stream: %w", err)
	}

	return nil
}

func (g *XLSXReportGenerator) initStyles() error {
	thinBorder := []excelize.Border{
		{Type: "left", Color: "D3D3D3", Style: 1},
		{Type: "right", Color: "D3D3D3", Style: 1},
		{Type: "top", Color: "D3D3D3", Style: 1},
		{Type: "bottom", Color: "D3D3D3", Style: 1},
	}

	var err error
	// Header Style (Navy Blue #1F497D with white bold font)
	g.headerStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "FFFFFF", Size: 11, Family: "Segoe UI"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#1F497D"}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center", WrapText: true},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Sub-Header Style
	g.subHeaderStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "1F497D", Size: 11, Family: "Segoe UI"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#DCE6F1"}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "left", Vertical: "center", WrapText: true},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Section Title Style
	g.sectionStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "1F497D", Size: 14, Family: "Segoe UI"},
		Alignment: &excelize.Alignment{Horizontal: "left", Vertical: "center"},
	})
	if err != nil {
		return err
	}

	// Metric Key Style
	g.metricKeyStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "333333", Size: 10, Family: "Segoe UI"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#F2F4F4"}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "left", Vertical: "center"},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Metric Value Style
	g.metricValStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "111111", Size: 10, Family: "Segoe UI"},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Data Cell Style
	g.dataCellStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Color: "222222", Size: 10, Family: "Segoe UI"},
		Alignment: &excelize.Alignment{Horizontal: "left", Vertical: "center", WrapText: true},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Center-aligned Data Cell Style
	g.centerCellStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Color: "222222", Size: 10, Family: "Segoe UI"},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center", WrapText: true},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Hyperlink Cell Style (Blue underlined)
	g.hyperlinkStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Color: "1265BE", Size: 10, Underline: "single", Family: "Segoe UI"},
		Alignment: &excelize.Alignment{Horizontal: "left", Vertical: "center", WrapText: true},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Semantic Pass Status (Green)
	g.passStatusStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "145A32", Size: 10, Family: "Segoe UI"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#D4EFDF"}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Semantic High / Critical Status (Red)
	g.highStatusStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "78281F", Size: 10, Family: "Segoe UI"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#FADBD8"}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Semantic Medium Status (Yellow)
	g.medStatusStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "7D6608", Size: 10, Family: "Segoe UI"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#FCF3CF"}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Semantic Low/Warn Status (Orange)
	g.warnStatusStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "6E2C00", Size: 10, Family: "Segoe UI"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#FDEBD0"}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Empty Sheet Note Style
	g.noteStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Italic: true, Color: "555555", Size: 10, Family: "Segoe UI"},
		Alignment: &excelize.Alignment{Horizontal: "left", Vertical: "center"},
	})
	if err != nil {
		return err
	}

	// Card Header Style
	g.cardHeaderStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "555555", Size: 9, Family: "Segoe UI"},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#EAEDED"}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Card Value Style
	g.cardValStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "1F497D", Size: 16, Family: "Segoe UI"},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	// Card Danger Value Style
	g.cardDangerStyle, err = g.file.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "900C3F", Size: 16, Family: "Segoe UI"},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    thinBorder,
	})
	if err != nil {
		return err
	}

	return nil
}

func (g *XLSXReportGenerator) buildExecutiveSummarySheet(report *audit.AuditReport) error {
	sheet := "Executive Summary"
	_, err := g.file.NewSheet(sheet)
	if err != nil {
		return err
	}

	// Title Block
	_ = g.file.SetCellValue(sheet, "B2", "GitLab Fleet Compliance & Security Audit")
	_ = g.file.SetCellStyle(sheet, "B2", "B2", g.sectionStyle)

	_ = g.file.SetCellValue(sheet, "B3", fmt.Sprintf("Report Generated: %s | Scan Duration: %s | Version: %s",
		report.GeneratedAt.UTC().Format(time.RFC1123), report.DurationString, report.GovernorVersion))

	initiator := report.InitiatorDescription()
	_ = g.file.SetCellValue(sheet, "B4", fmt.Sprintf("Audit Initiated By (Token User): %s", initiator))

	// Overview KPIs Table
	startRow := 6
	_ = g.file.SetCellValue(sheet, fmt.Sprintf("B%d", startRow), "Fleet Governance KPI Indicator")
	_ = g.file.SetCellValue(sheet, fmt.Sprintf("C%d", startRow), "Metric Value")
	_ = g.file.SetCellStyle(sheet, fmt.Sprintf("B%d", startRow), fmt.Sprintf("C%d", startRow), g.headerStyle)

	metrics := []struct {
		Label string
		Value any
	}{
		{"GitLab Fleet Governor Version", report.GovernorVersion},
		{"Audit Initiator (Token Identity)", initiator},
		{"Total Target Repositories Scanned", report.Summary.TotalProjectsScanned},
		{"Active Repositories (Governance Priority)", report.Summary.ActiveProjectsCount},
		{"Archived Repositories (De-prioritized)", report.Summary.ArchivedProjectsCount},
		{"Pending Deletion Repositories (Scheduled for Purge)", report.Summary.PendingDeletionProjectsCount},
		{"Fully Compliant Repositories", report.Summary.CompliantProjectsCount},
		{"Non-Compliant Repositories (Drift/Risk Detected)", report.Summary.NonCompliantProjectsCount},
		{"Incomplete Repositories (Checks Failed, Findings Missing)", report.Summary.IncompleteProjectsCount},
		{"Failed Audit Checks (see Audit Errors sheet)", report.Summary.AuditErrorCount},
		{"Total Audit Violations Detected", report.Summary.TotalViolations},
		{"Critical Severity Violations", report.Summary.CriticalSeverityCount},
		{"High Severity Violations", report.Summary.HighSeverityCount},
		{"Medium Severity Violations", report.Summary.MediumSeverityCount},
		{"Low Severity Violations", report.Summary.LowSeverityCount},
		{"Human Member Access Violations", report.Summary.HumanUserViolations},
		{"Bot / Service Account Indefinite Access", report.Summary.BotUserViolations},
		{"Total Unique Fleet Users Discovered", len(report.UserDirectory)},
	}

	for i, m := range metrics {
		row := startRow + 1 + i
		_ = g.file.SetCellValue(sheet, fmt.Sprintf("B%d", row), m.Label)
		_ = g.file.SetCellValue(sheet, fmt.Sprintf("C%d", row), m.Value)
		_ = g.file.SetCellStyle(sheet, fmt.Sprintf("B%d", row), fmt.Sprintf("B%d", row), g.metricKeyStyle)

		valStyle := g.metricValStyle
		if m.Label == "Critical Severity Violations" && report.Summary.CriticalSeverityCount > 0 {
			valStyle = g.highStatusStyle
		} else if m.Label == "High Severity Violations" && report.Summary.HighSeverityCount > 0 {
			valStyle = g.highStatusStyle
		} else if strings.HasPrefix(m.Label, "Incomplete Repositories") && report.Summary.IncompleteProjectsCount > 0 {
			valStyle = g.highStatusStyle
		} else if strings.HasPrefix(m.Label, "Failed Audit Checks") && report.Summary.AuditErrorCount > 0 {
			valStyle = g.highStatusStyle
		} else if m.Label == "Fully Compliant Repositories" && report.Summary.CompliantProjectsCount > 0 {
			valStyle = g.passStatusStyle
		}
		_ = g.file.SetCellStyle(sheet, fmt.Sprintf("C%d", row), fmt.Sprintf("C%d", row), valStyle)
	}

	// Module Breakdown Table
	modRow := startRow + len(metrics) + 2
	_ = g.file.SetCellValue(sheet, fmt.Sprintf("B%d", modRow), "Audit Module")
	_ = g.file.SetCellValue(sheet, fmt.Sprintf("C%d", modRow), "Violations Found")
	_ = g.file.SetCellStyle(sheet, fmt.Sprintf("B%d", modRow), fmt.Sprintf("C%d", modRow), g.headerStyle)

	modMetrics := []struct {
		Module string
		Count  int
	}{
		{"User Access & Expiration Auditor (user_access)", report.Summary.UserAccessViolations},
		{"Protected Branches Compliance Auditor (protected_branches)", report.Summary.ProtectedBranchViolations},
		{"Protected Environments Deployment Auditor (protected_environments)", report.Summary.ProtectedEnvViolations},
		{"Pipeline Retention & Cleanup Auditor (pipeline_retention)", report.Summary.PipelineRetentionViolations},
		{"Repository Files & CODEOWNERS Auditor (repository_files)", report.Summary.RepositoryFileViolations},
		{"Protected Tags Compliance Auditor (protected_tags)", report.Summary.ProtectedTagViolations},
		{"Deploy Keys Auditor (deploy_keys)", report.Summary.DeployKeyViolations},
		{"Deploy Tokens Auditor (deploy_tokens)", report.Summary.DeployTokenViolations},
		{"Access Tokens Auditor (access_tokens)", report.Summary.AccessTokenViolations},
		{"Group Settings Auditor (group_settings)", report.Summary.GroupSettingViolations},
		{"Policy Drift Auditor (policy_drift)", report.Summary.PolicyDriftViolations},
		{"Instance Users Auditor (instance_users)", report.Summary.InstanceUserViolations},
	}

	for i, mm := range modMetrics {
		row := modRow + 1 + i
		_ = g.file.SetCellValue(sheet, fmt.Sprintf("B%d", row), mm.Module)
		_ = g.file.SetCellValue(sheet, fmt.Sprintf("C%d", row), mm.Count)
		_ = g.file.SetCellStyle(sheet, fmt.Sprintf("B%d", row), fmt.Sprintf("B%d", row), g.metricKeyStyle)
		valStyle := g.passStatusStyle
		if mm.Count > 0 {
			valStyle = g.highStatusStyle
		}
		_ = g.file.SetCellStyle(sheet, fmt.Sprintf("C%d", row), fmt.Sprintf("C%d", row), valStyle)
	}

	// Licensing & Statutory Compliance Attestation Table
	if report.LicenseAttestation != nil {
		att := report.LicenseAttestation
		licRow := modRow + len(modMetrics) + 2
		_ = g.file.SetCellValue(sheet, fmt.Sprintf("B%d", licRow), "Commercial Licensing & Compliance Attestation (BSL 1.1 / SOC 2 / ISO 27001)")
		_ = g.file.SetCellValue(sheet, fmt.Sprintf("C%d", licRow), "Attestation Value")
		_ = g.file.SetCellStyle(sheet, fmt.Sprintf("B%d", licRow), fmt.Sprintf("C%d", licRow), g.headerStyle)

		capStr := fmt.Sprintf("%d Projects", att.MaxProjects)
		if att.MaxProjects == 0 {
			capStr = "Unlimited Projects"
		}

		verStr := att.GovernorVersion
		if verStr == "" {
			verStr = report.GovernorVersion
		}

		licRows := []struct {
			Key string
			Val string
		}{
			{"GitLab Fleet Governor Version", verStr},
			{"Governing License Model", att.LicenseModel},
			{"Entitlement Status", att.Status},
			{"Licensed Customer / Entity", att.LicensedTo},
			{"Subscription Tier", att.Tier},
			{"Fleet Project Capacity Limit", capStr},
			{"Governed Projects in Audit", fmt.Sprintf("%d Projects", att.DiscoveredProjects)},
			{"3-Year Apache 2.0 Change Date", att.ChangeDate},
			{"Statutory Compliance Attestation", att.AttestationStatement},
		}

		for i, lr := range licRows {
			row := licRow + 1 + i
			_ = g.file.SetCellValue(sheet, fmt.Sprintf("B%d", row), lr.Key)
			_ = g.file.SetCellValue(sheet, fmt.Sprintf("C%d", row), lr.Val)
			_ = g.file.SetCellStyle(sheet, fmt.Sprintf("B%d", row), fmt.Sprintf("B%d", row), g.metricKeyStyle)
			valStyle := g.dataCellStyle
			if lr.Key == "Entitlement Status" {
				switch att.Status {
				case "VALID_COMMERCIAL", "APACHE_2_CONVERTED":
					valStyle = g.passStatusStyle
				case "OPERATING_IN_GRACE_PERIOD":
					valStyle = g.warnStatusStyle
				default:
					valStyle = g.centerCellStyle
				}
			}
			_ = g.file.SetCellStyle(sheet, fmt.Sprintf("C%d", row), fmt.Sprintf("C%d", row), valStyle)
		}
	}

	_ = g.file.SetColWidth(sheet, "A", "A", 4)
	_ = g.file.SetColWidth(sheet, "B", "B", 65)
	_ = g.file.SetColWidth(sheet, "C", "C", 25)

	return nil
}

func (g *XLSXReportGenerator) buildUserAccessSheet(report *audit.AuditReport) error {
	sheet := "User Access"
	_, err := g.file.NewSheet(sheet)
	if err != nil {
		return err
	}

	headers := []string{
		"Project ID",
		"Project Name",
		"Project State",
		"Project URL",
		"Username",
		"Member Name",
		"Email",
		"Access Role",
		"Access Level",
		"Membership Type",
		"Expiration Date",
		"Status",
		"Violation Type",
		"Details",
		"Remediation",
		"Severity Adjustment",
	}
	if g.multi {
		headers = append(headers, "Instance")
	}

	for colIdx, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(colIdx+1, 1)
		_ = g.file.SetCellValue(sheet, cell, h)
	}
	lastHeaderCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = g.file.SetCellStyle(sheet, "A1", lastHeaderCell, g.headerStyle)

	var spans []projectSpan
	var currentSpan *projectSpan

	maxColLengths := make([]int, len(headers))
	for i, h := range headers {
		maxColLengths[i] = len(h)
	}

	row := 2
	for _, f := range report.UserAccessFindings {
		if currentSpan == nil || currentSpan.ProjectID != f.ProjectID {
			if currentSpan != nil {
				spans = append(spans, *currentSpan)
			}
			currentSpan = &projectSpan{
				ProjectID: f.ProjectID,
				StartRow:  row,
				EndRow:    row,
			}
		} else {
			currentSpan.EndRow = row
		}

		expStr := "Indefinite (None)"
		if f.HasExpiration {
			expStr = f.ExpiresAt
		}

		projState := f.ProjectStatus
		if projState == "" {
			projState = "Active"
		}

		memType := membershipTypeLabel(f)

		values := []any{
			f.ProjectID,
			f.ProjectName,
			projState,
			f.ProjectWebURL,
			"@" + f.Username,
			f.Name,
			f.Email,
			f.AccessRoleName,
			f.AccessLevel,
			memType,
			expStr,
			string(f.Severity),
			f.ViolationType,
			f.Details,
			f.Remediation,
			audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus),
		}
		if g.multi {
			values = append(values, f.Instance)
		}

		for colIdx, val := range values {
			cell, _ := excelize.CoordinatesToCellName(colIdx+1, row)
			_ = g.file.SetCellValue(sheet, cell, val)

			strVal := fmt.Sprintf("%v", val)
			for _, line := range strings.Split(strVal, "\n") {
				if len(line) > maxColLengths[colIdx] {
					maxColLengths[colIdx] = len(line)
				}
			}

			switch colIdx {
			case 0, 2, 8, 9:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
			case 3: // Hyperlink
				if isWebURL(f.ProjectWebURL) {
					_ = g.file.SetCellHyperLink(sheet, cell, f.ProjectWebURL, "External")
					_ = g.file.SetCellStyle(sheet, cell, cell, g.hyperlinkStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
				}
			case 11: // Status
				_ = g.file.SetCellStyle(sheet, cell, cell, g.severityStyle(f.Severity))
			default:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
			}
		}

		row++
	}

	if currentSpan != nil {
		spans = append(spans, *currentSpan)
	}

	g.mergeProjectSpans(sheet, spans)

	g.finishSheet(sheet, len(headers), row-2)
	g.applyColumnWidths(sheet, maxColLengths)
	return nil
}

func (g *XLSXReportGenerator) buildBotAccessSheet(report *audit.AuditReport) error {
	sheet := "Bots & Service Accounts"
	_, err := g.file.NewSheet(sheet)
	if err != nil {
		return err
	}

	headers := []string{
		"Project ID",
		"Project Name",
		"Project State",
		"Project URL",
		"Bot / Account",
		"Bot Name / Description",
		"Email",
		"Access Role",
		"Access Level",
		"Membership Type",
		"Expiration Date",
		"Status",
		"Violation Type",
		"Details",
		"Remediation",
		"Severity Adjustment",
	}
	if g.multi {
		headers = append(headers, "Instance")
	}

	for colIdx, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(colIdx+1, 1)
		_ = g.file.SetCellValue(sheet, cell, h)
	}
	lastHeaderCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = g.file.SetCellStyle(sheet, "A1", lastHeaderCell, g.headerStyle)

	var spans []projectSpan
	var currentSpan *projectSpan

	maxColLengths := make([]int, len(headers))
	for i, h := range headers {
		maxColLengths[i] = len(h)
	}

	row := 2
	for _, f := range report.BotAccessFindings {
		if currentSpan == nil || currentSpan.ProjectID != f.ProjectID {
			if currentSpan != nil {
				spans = append(spans, *currentSpan)
			}
			currentSpan = &projectSpan{
				ProjectID: f.ProjectID,
				StartRow:  row,
				EndRow:    row,
			}
		} else {
			currentSpan.EndRow = row
		}

		expStr := "Indefinite (None)"
		if f.HasExpiration {
			expStr = f.ExpiresAt
		}

		projState := f.ProjectStatus
		if projState == "" {
			projState = "Active"
		}

		memType := membershipTypeLabel(f)

		values := []any{
			f.ProjectID,
			f.ProjectName,
			projState,
			f.ProjectWebURL,
			"@" + f.Username,
			f.Name,
			f.Email,
			f.AccessRoleName,
			f.AccessLevel,
			memType,
			expStr,
			string(f.Severity),
			f.ViolationType,
			f.Details,
			f.Remediation,
			audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus),
		}
		if g.multi {
			values = append(values, f.Instance)
		}

		for colIdx, val := range values {
			cell, _ := excelize.CoordinatesToCellName(colIdx+1, row)
			_ = g.file.SetCellValue(sheet, cell, val)

			strVal := fmt.Sprintf("%v", val)
			for _, line := range strings.Split(strVal, "\n") {
				if len(line) > maxColLengths[colIdx] {
					maxColLengths[colIdx] = len(line)
				}
			}

			switch colIdx {
			case 0, 2, 8, 9:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
			case 3: // Hyperlink
				if isWebURL(f.ProjectWebURL) {
					_ = g.file.SetCellHyperLink(sheet, cell, f.ProjectWebURL, "External")
					_ = g.file.SetCellStyle(sheet, cell, cell, g.hyperlinkStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
				}
			case 11: // Status
				_ = g.file.SetCellStyle(sheet, cell, cell, g.severityStyle(f.Severity))
			default:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
			}
		}

		row++
	}

	if currentSpan != nil {
		spans = append(spans, *currentSpan)
	}

	g.mergeProjectSpans(sheet, spans)

	g.finishSheet(sheet, len(headers), row-2)
	g.applyColumnWidths(sheet, maxColLengths)
	return nil
}

func (g *XLSXReportGenerator) buildProtectedBranchesSheet(report *audit.AuditReport) error {
	sheet := "Protected Branch Access"
	_, err := g.file.NewSheet(sheet)
	if err != nil {
		return err
	}

	headers := []string{
		"Project ID",
		"Project Name",
		"Project State",
		"Project URL",
		"Branch Name",
		"Default?",
		"Protected?",
		"Force Push Allowed?",
		"Code Owner Approval Required?",
		"Push Access Summary",
		"Direct User Push Grants",
		"Merge Access Summary",
		"Status",
		"Violations / Details",
		"Remediation",
		"Severity Adjustment",
	}
	if g.multi {
		headers = append(headers, "Instance")
	}

	for colIdx, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(colIdx+1, 1)
		_ = g.file.SetCellValue(sheet, cell, h)
	}
	lastHeaderCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = g.file.SetCellStyle(sheet, "A1", lastHeaderCell, g.headerStyle)

	var spans []projectSpan
	var currentSpan *projectSpan

	maxColLengths := make([]int, len(headers))
	for i, h := range headers {
		maxColLengths[i] = len(h)
	}

	row := 2
	for _, f := range report.ProtectedBranchFindings {
		if currentSpan == nil || currentSpan.ProjectID != f.ProjectID {
			if currentSpan != nil {
				spans = append(spans, *currentSpan)
			}
			currentSpan = &projectSpan{
				ProjectID: f.ProjectID,
				StartRow:  row,
				EndRow:    row,
			}
		} else {
			currentSpan.EndRow = row
		}

		directUsersStr := "None"
		if len(f.DirectUserPushGrants) > 0 {
			directUsersStr = strings.Join(f.DirectUserPushGrants, ", ")
		}

		forcePushStr := "No"
		if f.AllowForcePush {
			forcePushStr = "YES (Violation)"
		}

		codeOwnerStr := "YES (Enforced)"
		if !f.CodeOwnerApprovalRequired {
			codeOwnerStr = "NO (Missing)"
			if noCodeOwnersFile(f) {
				codeOwnerStr = "NO (No CODEOWNERS file)"
			}
		}

		projState := f.ProjectStatus
		if projState == "" {
			projState = "Active"
		}

		values := []any{
			f.ProjectID,
			f.ProjectName,
			projState,
			f.ProjectWebURL,
			f.BranchName,
			boolToYesNo(f.IsDefaultBranch),
			boolToYesNo(f.IsProtected),
			forcePushStr,
			codeOwnerStr,
			f.PushAccessLevelsSummary,
			directUsersStr,
			f.MergeAccessLevelsSummary,
			string(f.Severity),
			f.Details,
			f.Remediation,
			audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus),
		}
		if g.multi {
			values = append(values, f.Instance)
		}

		for colIdx, val := range values {
			cell, _ := excelize.CoordinatesToCellName(colIdx+1, row)
			_ = g.file.SetCellValue(sheet, cell, val)

			strVal := fmt.Sprintf("%v", val)
			for _, line := range strings.Split(strVal, "\n") {
				if len(line) > maxColLengths[colIdx] {
					maxColLengths[colIdx] = len(line)
				}
			}

			switch colIdx {
			case 0, 2, 5, 6:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
			case 3: // URL
				if isWebURL(f.ProjectWebURL) {
					_ = g.file.SetCellHyperLink(sheet, cell, f.ProjectWebURL, "External")
					_ = g.file.SetCellStyle(sheet, cell, cell, g.hyperlinkStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
				}
			case 7: // Force push
				if f.AllowForcePush {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.highStatusStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.passStatusStyle)
				}
			case 8: // Code Owner
				if !f.CodeOwnerApprovalRequired && !noCodeOwnersFile(f) {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.highStatusStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.passStatusStyle)
				}
			case 10: // Direct user push
				if len(f.DirectUserPushGrants) > 0 {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.highStatusStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
				}
			case 12: // Status
				_ = g.file.SetCellStyle(sheet, cell, cell, g.severityStyle(f.Severity))
			default:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
			}
		}

		row++
	}

	if currentSpan != nil {
		spans = append(spans, *currentSpan)
	}

	g.mergeProjectSpans(sheet, spans)

	g.finishSheet(sheet, len(headers), row-2)
	g.applyColumnWidths(sheet, maxColLengths)
	return nil
}

func (g *XLSXReportGenerator) buildProtectedEnvironmentsSheet(report *audit.AuditReport) error {
	sheet := "Protected Environments Access"
	_, err := g.file.NewSheet(sheet)
	if err != nil {
		return err
	}

	headers := []string{
		"Project ID",
		"Project Name",
		"Project State",
		"Project URL",
		"Environment Name",
		"Production Tier?",
		"Required Approvals",
		"Deploy Access Summary",
		"Direct User Deploy Grants",
		"Direct Group Deploy Grants",
		"Status",
		"Violations / Details",
		"Remediation",
		"Severity Adjustment",
	}
	if g.multi {
		headers = append(headers, "Instance")
	}

	for colIdx, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(colIdx+1, 1)
		_ = g.file.SetCellValue(sheet, cell, h)
	}
	lastHeaderCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = g.file.SetCellStyle(sheet, "A1", lastHeaderCell, g.headerStyle)

	var spans []projectSpan
	var currentSpan *projectSpan

	maxColLengths := make([]int, len(headers))
	for i, h := range headers {
		maxColLengths[i] = len(h)
	}

	row := 2
	for _, f := range report.ProtectedEnvFindings {
		if currentSpan == nil || currentSpan.ProjectID != f.ProjectID {
			if currentSpan != nil {
				spans = append(spans, *currentSpan)
			}
			currentSpan = &projectSpan{
				ProjectID: f.ProjectID,
				StartRow:  row,
				EndRow:    row,
			}
		} else {
			currentSpan.EndRow = row
		}

		directUsersStr := "None"
		if len(f.DirectUserDeployGrants) > 0 {
			directUsersStr = strings.Join(f.DirectUserDeployGrants, ", ")
		}
		directGroupsStr := "None"
		if len(f.DirectGroupDeployGrants) > 0 {
			directGroupsStr = strings.Join(f.DirectGroupDeployGrants, ", ")
		}

		projState := f.ProjectStatus
		if projState == "" {
			projState = "Active"
		}

		values := []any{
			f.ProjectID,
			f.ProjectName,
			projState,
			f.ProjectWebURL,
			f.EnvironmentName,
			boolToYesNo(f.IsProduction),
			f.RequiredApprovalCount,
			f.DeployAccessLevelsSummary,
			directUsersStr,
			directGroupsStr,
			string(f.Severity),
			f.Details,
			f.Remediation,
			audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus),
		}
		if g.multi {
			values = append(values, f.Instance)
		}

		for colIdx, val := range values {
			cell, _ := excelize.CoordinatesToCellName(colIdx+1, row)
			_ = g.file.SetCellValue(sheet, cell, val)

			strVal := fmt.Sprintf("%v", val)
			for _, line := range strings.Split(strVal, "\n") {
				if len(line) > maxColLengths[colIdx] {
					maxColLengths[colIdx] = len(line)
				}
			}

			switch colIdx {
			case 0, 2, 5, 6:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
			case 3: // URL
				if isWebURL(f.ProjectWebURL) {
					_ = g.file.SetCellHyperLink(sheet, cell, f.ProjectWebURL, "External")
					_ = g.file.SetCellStyle(sheet, cell, cell, g.hyperlinkStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
				}
			case 8: // Direct user deploy
				if len(f.DirectUserDeployGrants) > 0 {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.highStatusStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
				}
			case 10: // Status
				_ = g.file.SetCellStyle(sheet, cell, cell, g.severityStyle(f.Severity))
			default:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
			}
		}

		row++
	}

	if currentSpan != nil {
		spans = append(spans, *currentSpan)
	}

	g.mergeProjectSpans(sheet, spans)

	g.finishSheet(sheet, len(headers), row-2)
	g.applyColumnWidths(sheet, maxColLengths)
	return nil
}

func (g *XLSXReportGenerator) buildPipelineRetentionSheet(report *audit.AuditReport) error {
	sheet := "Pipeline Retention"
	_, err := g.file.NewSheet(sheet)
	if err != nil {
		return err
	}

	headers := []string{
		"Project ID",
		"Project Name",
		"Project State",
		"Project URL",
		"Retention Policy",
		"Retention (Days)",
		"Stale Pipelines Found",
		"Oldest Pipeline ID",
		"Oldest Pipeline Ref",
		"Oldest Pipeline Created",
		"Oldest Age (Days)",
		"Status",
		"Violation Type",
		"Details",
		"Remediation",
		"Severity Adjustment",
	}
	if g.multi {
		headers = append(headers, "Instance")
	}

	for colIdx, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(colIdx+1, 1)
		_ = g.file.SetCellValue(sheet, cell, h)
	}
	lastHeaderCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = g.file.SetCellStyle(sheet, "A1", lastHeaderCell, g.headerStyle)

	var spans []projectSpan
	var currentSpan *projectSpan

	maxColLengths := make([]int, len(headers))
	for i, h := range headers {
		maxColLengths[i] = len(h)
	}

	row := 2
	for _, f := range report.PipelineRetentionFindings {
		if currentSpan == nil || currentSpan.ProjectID != f.ProjectID {
			if currentSpan != nil {
				spans = append(spans, *currentSpan)
			}
			currentSpan = &projectSpan{
				ProjectID: f.ProjectID,
				StartRow:  row,
				EndRow:    row,
			}
		} else {
			currentSpan.EndRow = row
		}

		projState := f.ProjectStatus
		if projState == "" {
			projState = "Active"
		}

		policyStr := "Disabled (0s)"
		if f.HasRetentionConfigured {
			policyStr = fmt.Sprintf("Configured (%dd / %ds)", f.RetentionDays, f.RetentionSeconds)
		}

		oldestIDStr := "-"
		if f.OldestPipelineID > 0 {
			oldestIDStr = fmt.Sprintf("#%d", f.OldestPipelineID)
		}

		oldestRefStr := "-"
		if f.OldestPipelineRef != "" {
			oldestRefStr = f.OldestPipelineRef
		}

		oldestCreatedStr := "-"
		if f.OldestPipelineCreated != "" {
			oldestCreatedStr = f.OldestPipelineCreated
		}

		oldestAgeStr := "-"
		if f.OldestPipelineAgeDays > 0 {
			oldestAgeStr = fmt.Sprintf("%dd", f.OldestPipelineAgeDays)
		}

		values := []any{
			f.ProjectID,
			f.ProjectName,
			projState,
			f.ProjectWebURL,
			policyStr,
			f.RetentionDays,
			f.StalePipelinesCount,
			oldestIDStr,
			oldestRefStr,
			oldestCreatedStr,
			oldestAgeStr,
			string(f.Severity),
			f.ViolationType,
			f.Details,
			f.Remediation,
			audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus),
		}
		if g.multi {
			values = append(values, f.Instance)
		}

		for colIdx, val := range values {
			cell, _ := excelize.CoordinatesToCellName(colIdx+1, row)
			_ = g.file.SetCellValue(sheet, cell, val)

			strVal := fmt.Sprintf("%v", val)
			for _, line := range strings.Split(strVal, "\n") {
				if len(line) > maxColLengths[colIdx] {
					maxColLengths[colIdx] = len(line)
				}
			}

			switch colIdx {
			case 0, 2, 5, 6, 7, 8, 9, 10:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
			case 3: // URL
				if isWebURL(f.ProjectWebURL) {
					_ = g.file.SetCellHyperLink(sheet, cell, f.ProjectWebURL, "External")
					_ = g.file.SetCellStyle(sheet, cell, cell, g.hyperlinkStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
				}
			case 11: // Status
				_ = g.file.SetCellStyle(sheet, cell, cell, g.severityStyle(f.Severity))
			default:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
			}
		}

		row++
	}

	if currentSpan != nil {
		spans = append(spans, *currentSpan)
	}

	g.mergeProjectSpans(sheet, spans)

	g.finishSheet(sheet, len(headers), row-2)
	g.applyColumnWidths(sheet, maxColLengths)
	return nil
}

func (g *XLSXReportGenerator) buildRepositoryFilesSheet(report *audit.AuditReport) error {
	sheet := "Repository Files"
	_, err := g.file.NewSheet(sheet)
	if err != nil {
		return err
	}

	headers := []string{
		"Project ID",
		"Project Name",
		"Project State",
		"Project URL",
		"File Path",
		"Target Branch",
		"File Exists",
		"Status",
		"Violation Type",
		"Details",
		"Remediation",
		"Severity Adjustment",
	}
	if g.multi {
		headers = append(headers, "Instance")
	}

	for colIdx, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(colIdx+1, 1)
		_ = g.file.SetCellValue(sheet, cell, h)
	}
	lastHeaderCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = g.file.SetCellStyle(sheet, "A1", lastHeaderCell, g.headerStyle)

	var spans []projectSpan
	var currentSpan *projectSpan

	maxColLengths := make([]int, len(headers))
	for i, h := range headers {
		maxColLengths[i] = len(h)
	}

	row := 2
	for _, f := range report.RepositoryFileFindings {
		if currentSpan == nil || currentSpan.ProjectID != f.ProjectID {
			if currentSpan != nil {
				spans = append(spans, *currentSpan)
			}
			currentSpan = &projectSpan{
				ProjectID: f.ProjectID,
				StartRow:  row,
				EndRow:    row,
			}
		} else {
			currentSpan.EndRow = row
		}

		existsStr := "No"
		if f.FileExists {
			existsStr = "Yes"
		}

		values := []any{
			f.ProjectID,
			f.ProjectPath,
			f.ProjectStatus,
			f.ProjectWebURL,
			f.FilePath,
			f.TargetBranch,
			existsStr,
			string(f.Severity),
			f.ViolationType,
			f.Details,
			f.Remediation,
			audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus),
		}
		if g.multi {
			values = append(values, f.Instance)
		}

		for colIdx, val := range values {
			cell, _ := excelize.CoordinatesToCellName(colIdx+1, row)
			_ = g.file.SetCellValue(sheet, cell, val)

			strVal := fmt.Sprintf("%v", val)
			for _, line := range strings.Split(strVal, "\n") {
				if len(line) > maxColLengths[colIdx] {
					maxColLengths[colIdx] = len(line)
				}
			}

			switch colIdx {
			case 0, 2, 5, 6:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
			case 3: // URL
				if isWebURL(f.ProjectWebURL) {
					_ = g.file.SetCellHyperLink(sheet, cell, f.ProjectWebURL, "External")
					_ = g.file.SetCellStyle(sheet, cell, cell, g.hyperlinkStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
				}
			case 7: // Status
				_ = g.file.SetCellStyle(sheet, cell, cell, g.severityStyle(f.Severity))
			default:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
			}
		}

		row++
	}

	if currentSpan != nil {
		spans = append(spans, *currentSpan)
	}

	g.mergeProjectSpans(sheet, spans)

	g.finishSheet(sheet, len(headers), row-2)
	g.applyColumnWidths(sheet, maxColLengths)
	return nil
}

func (g *XLSXReportGenerator) buildProtectedTagsSheet(report *audit.AuditReport) error {
	sheet := "Protected Tags"
	_, err := g.file.NewSheet(sheet)
	if err != nil {
		return err
	}

	headers := []string{
		"Project ID",
		"Project Name",
		"Project State",
		"Project URL",
		"Tag Pattern",
		"Protected?",
		"Create Access Summary",
		"Direct User Create Grants",
		"Direct Group Create Grants",
		"Status",
		"Violations / Details",
		"Remediation",
		"Severity Adjustment",
	}
	if g.multi {
		headers = append(headers, "Instance")
	}

	for colIdx, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(colIdx+1, 1)
		_ = g.file.SetCellValue(sheet, cell, h)
	}
	lastHeaderCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = g.file.SetCellStyle(sheet, "A1", lastHeaderCell, g.headerStyle)

	var spans []projectSpan
	var currentSpan *projectSpan

	maxColLengths := make([]int, len(headers))
	for i, h := range headers {
		maxColLengths[i] = len(h)
	}

	row := 2
	for _, f := range report.ProtectedTagFindings {
		if currentSpan == nil || currentSpan.ProjectID != f.ProjectID {
			if currentSpan != nil {
				spans = append(spans, *currentSpan)
			}
			currentSpan = &projectSpan{
				ProjectID: f.ProjectID,
				StartRow:  row,
				EndRow:    row,
			}
		} else {
			currentSpan.EndRow = row
		}

		directUsersStr := "None"
		if len(f.DirectUserCreateGrants) > 0 {
			directUsersStr = strings.Join(f.DirectUserCreateGrants, ", ")
		}

		directGroupsStr := "None"
		if len(f.DirectGroupCreateGrants) > 0 {
			directGroupsStr = strings.Join(f.DirectGroupCreateGrants, ", ")
		}

		projState := f.ProjectStatus
		if projState == "" {
			projState = "Active"
		}

		values := []any{
			f.ProjectID,
			f.ProjectName,
			projState,
			f.ProjectWebURL,
			f.TagNamePattern,
			boolToYesNo(f.IsProtected),
			f.CreateAccessLevelsSummary,
			directUsersStr,
			directGroupsStr,
			string(f.Severity),
			f.Details,
			f.Remediation,
			audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus),
		}
		if g.multi {
			values = append(values, f.Instance)
		}

		for colIdx, val := range values {
			cell, _ := excelize.CoordinatesToCellName(colIdx+1, row)
			_ = g.file.SetCellValue(sheet, cell, val)

			strVal := fmt.Sprintf("%v", val)
			for _, line := range strings.Split(strVal, "\n") {
				if len(line) > maxColLengths[colIdx] {
					maxColLengths[colIdx] = len(line)
				}
			}

			switch colIdx {
			case 0, 2, 5:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
			case 3: // URL
				if isWebURL(f.ProjectWebURL) {
					_ = g.file.SetCellHyperLink(sheet, cell, f.ProjectWebURL, "External")
					_ = g.file.SetCellStyle(sheet, cell, cell, g.hyperlinkStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
				}
			case 7: // Direct user create
				if len(f.DirectUserCreateGrants) > 0 {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.highStatusStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
				}
			case 8: // Direct group create
				_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
			case 9: // Status
				_ = g.file.SetCellStyle(sheet, cell, cell, g.severityStyle(f.Severity))
			default:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
			}
		}

		row++
	}

	if currentSpan != nil {
		spans = append(spans, *currentSpan)
	}

	g.mergeProjectSpans(sheet, spans)

	g.finishSheet(sheet, len(headers), row-2)
	g.applyColumnWidths(sheet, maxColLengths)
	return nil
}

func (g *XLSXReportGenerator) buildUserDirectorySheet(report *audit.AuditReport) error {
	sheet := "User Directory"
	_, err := g.file.NewSheet(sheet)
	if err != nil {
		return err
	}

	headers := []string{
		"User ID",
		"Username",
		"Full Name",
		"Email",
		"Account Type",
		"State",
		"Projects Accessible",
		"Profile URL",
	}
	if g.multi {
		headers = append(headers, "Instance")
	}

	for colIdx, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(colIdx+1, 1)
		_ = g.file.SetCellValue(sheet, cell, h)
	}
	lastHeaderCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = g.file.SetCellStyle(sheet, "A1", lastHeaderCell, g.headerStyle)

	maxColLengths := make([]int, len(headers))
	for i, h := range headers {
		maxColLengths[i] = len(h)
	}

	row := 2
	for _, u := range report.UserDirectory {
		email := u.Email
		if email == "" {
			email = "N/A"
		}
		state := u.State
		if state == "" {
			state = "active"
		}

		values := []any{
			u.ID,
			"@" + u.Username,
			u.Name,
			email,
			u.AccountType,
			state,
			u.ProjectsCount,
			u.WebURL,
		}
		if g.multi {
			values = append(values, u.Instance)
		}

		for colIdx, val := range values {
			cell, _ := excelize.CoordinatesToCellName(colIdx+1, row)
			_ = g.file.SetCellValue(sheet, cell, val)

			strVal := fmt.Sprintf("%v", val)
			if len(strVal) > maxColLengths[colIdx] {
				maxColLengths[colIdx] = len(strVal)
			}

			switch colIdx {
			case 0, 5, 6:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.centerCellStyle)
			case 4: // Account Type
				if u.IsBot {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.warnStatusStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.passStatusStyle)
				}
			case 7: // URL
				if isWebURL(u.WebURL) {
					_ = g.file.SetCellHyperLink(sheet, cell, u.WebURL, "External")
					_ = g.file.SetCellStyle(sheet, cell, cell, g.hyperlinkStyle)
				} else {
					_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
				}
			default:
				_ = g.file.SetCellStyle(sheet, cell, cell, g.dataCellStyle)
			}
		}
		row++
	}

	g.finishSheet(sheet, len(headers), row-2)
	g.applyColumnWidths(sheet, maxColLengths)
	return nil
}

// projectSpan is the run of rows that one project's findings fill.
type projectSpan struct {
	ProjectID int64
	StartRow  int
	EndRow    int
}

// mergeProjectSpans merges the project columns (ID, name, state, URL) over
// each project's rows when the workbook was asked to merge them.
func (g *XLSXReportGenerator) mergeProjectSpans(sheet string, spans []projectSpan) {
	if !g.mergeProjectCells {
		return
	}
	for _, span := range spans {
		if span.StartRow < span.EndRow {
			for col := 1; col <= 4; col++ {
				topCell, _ := excelize.CoordinatesToCellName(col, span.StartRow)
				bottomCell, _ := excelize.CoordinatesToCellName(col, span.EndRow)
				_ = g.file.MergeCell(sheet, topCell, bottomCell)
			}
		}
	}
}

// sheetModules maps each findings sheet to the audit module that fills it.
var sheetModules = map[string]audit.ModuleName{
	"User Access":                   audit.ModuleUserAccess,
	"Bots & Service Accounts":       audit.ModuleUserAccess,
	"Protected Branch Access":       audit.ModuleProtectedBranches,
	"Protected Environments Access": audit.ModuleProtectedEnvironments,
	"Pipeline Retention":            audit.ModulePipelineRetention,
	"Repository Files":              audit.ModuleRepositoryFiles,
	"Protected Tags":                audit.ModuleProtectedTags,
	"Deploy Keys":                   audit.ModuleDeployKeys,
	"Deploy Tokens":                 audit.ModuleDeployTokens,
	"Access Tokens":                 audit.ModuleAccessTokens,
	"Group Settings":                audit.ModuleGroupSettings,
	"Policy Drift":                  audit.ModulePolicyDrift,
	"Instance Users":                audit.ModuleInstanceUsers,
}

// emptySheetNote says why a sheet has no rows.
func (g *XLSXReportGenerator) emptySheetNote(sheet string) (note string, ran bool) {
	m, ok := sheetModules[sheet]
	if !ok {
		return "No rows.", true
	}
	if !g.activeModules[string(m)] {
		return fmt.Sprintf("Not run: the %s module was not selected for this audit (--modules).", m), false
	}
	switch m {
	case audit.ModuleRepositoryFiles:
		return "No findings: repository_files reports only missing or drifted files listed under policies.repository_files, and found none (or the policy lists no files).", true
	case audit.ModuleGroupSettings:
		return "No findings: group_settings checks the groups in scope, and this audit had none.", true
	case audit.ModuleDeployTokens:
		return "No findings: no project or group in scope has deploy tokens.", true
	case audit.ModuleAccessTokens:
		return "No findings: no active personal, project or group access tokens were found.", true
	case audit.ModuleDeployKeys:
		return "No findings: no project in scope has deploy keys enabled.", true
	case audit.ModulePolicyDrift:
		return "No findings: policy_drift compares projects and groups with the policy sections, and none applied.", true
	case audit.ModuleInstanceUsers:
		return "No findings: the instance has no active administrators, external users or users without two-factor authentication to list.", true
	}
	return fmt.Sprintf("No findings: the %s module found nothing to report.", m), true
}

// finishSheet makes a findings sheet easy to work with: the header row
// stays frozen and carries an autofilter. A sheet with no data rows gets
// one line saying why, and is hidden when its module did not run.
func (g *XLSXReportGenerator) finishSheet(sheet string, cols, dataRows int) {
	_ = g.file.SetPanes(sheet, &excelize.Panes{
		Freeze:      true,
		YSplit:      1,
		TopLeftCell: "A2",
		ActivePane:  "bottomLeft",
	})
	if dataRows <= 0 {
		note, ran := g.emptySheetNote(sheet)
		_ = g.file.SetCellValue(sheet, "A2", note)
		lastCell, _ := excelize.CoordinatesToCellName(cols, 2)
		_ = g.file.MergeCell(sheet, "A2", lastCell)
		_ = g.file.SetCellStyle(sheet, "A2", lastCell, g.noteStyle)
		if !ran {
			_ = g.file.SetSheetVisible(sheet, false)
		}
		return
	}
	lastCell, _ := excelize.CoordinatesToCellName(cols, dataRows+1)
	_ = g.file.AutoFilter(sheet, "A1:"+lastCell, nil)
}

func (g *XLSXReportGenerator) severityStyle(s audit.Severity) int {
	switch s {
	case audit.SeverityCritical, audit.SeverityHigh:
		return g.highStatusStyle
	case audit.SeverityMedium:
		return g.medStatusStyle
	case audit.SeverityLow, audit.SeverityInfo:
		return g.warnStatusStyle
	case audit.SeverityPass:
		return g.passStatusStyle
	default:
		return g.centerCellStyle
	}
}

func (g *XLSXReportGenerator) applyColumnWidths(sheet string, maxLens []int) {
	for i, length := range maxLens {
		colName, _ := excelize.CoordinatesToCellName(i+1, 1)
		colLetter := strings.TrimRight(colName, "1")

		width := float64(length + 3)
		if width < 12 {
			width = 12
		}
		if width > 60 {
			width = 60
		}

		_ = g.file.SetColWidth(sheet, colLetter, colLetter, width)
	}
}

func boolToYesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

// buildInstancesSheet lists the GitLab instances covered by a multi-instance audit.
func (g *XLSXReportGenerator) buildInstancesSheet(report *audit.AuditReport) error {
	sheet := "GitLab Instances"
	if _, err := g.file.NewSheet(sheet); err != nil {
		return err
	}
	headers := []string{"Instance", "API URL", "Audited As", "Projects Scanned", "Violations", "Status"}
	for colIdx, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(colIdx+1, 1)
		_ = g.file.SetCellValue(sheet, cell, h)
	}
	lastHeaderCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = g.file.SetCellStyle(sheet, "A1", lastHeaderCell, g.headerStyle)

	maxColLengths := make([]int, len(headers))
	for i, h := range headers {
		maxColLengths[i] = len(h)
	}
	for r, in := range report.Instances {
		identity := ""
		if in.AuthenticatedUser != nil {
			identity = "@" + in.AuthenticatedUser.Username
		}
		status, statusStyle := "OK", g.passStatusStyle
		if in.Error != "" {
			status, statusStyle = "FAILED: "+in.Error, g.highStatusStyle
		}
		values := []any{in.Name, in.BaseURL, identity, in.ProjectsScanned, in.Violations, status}
		for colIdx, val := range values {
			cell, _ := excelize.CoordinatesToCellName(colIdx+1, r+2)
			_ = g.file.SetCellValue(sheet, cell, val)
			style := g.dataCellStyle
			switch colIdx {
			case 3, 4:
				style = g.centerCellStyle
			case 5:
				style = statusStyle
			}
			_ = g.file.SetCellStyle(sheet, cell, cell, style)
			if l := len(fmt.Sprintf("%v", val)); l > maxColLengths[colIdx] {
				maxColLengths[colIdx] = l
			}
		}
	}
	g.finishSheet(sheet, len(headers), len(report.Instances))
	g.applyColumnWidths(sheet, maxColLengths)
	return nil
}

// xlsxRow is one row of a generic findings sheet.
type xlsxRow struct {
	values   []any
	severity audit.Severity
	url      string
	instance string
}

// buildFindingsSheet writes a findings sheet: a header row, then one row per
// finding with the link column (linkCol) hyperlinked when it is an http(s)
// URL and the severity column (sevCol) colour-coded. In a multi-instance
// report an Instance column is appended.
func (g *XLSXReportGenerator) buildFindingsSheet(sheet string, headers []string, linkCol, sevCol int, rows []xlsxRow) error {
	if _, err := g.file.NewSheet(sheet); err != nil {
		return err
	}
	if g.multi {
		headers = append(headers, "Instance")
	}
	for colIdx, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(colIdx+1, 1)
		_ = g.file.SetCellValue(sheet, cell, h)
	}
	lastHeaderCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = g.file.SetCellStyle(sheet, "A1", lastHeaderCell, g.headerStyle)

	maxLens := make([]int, len(headers))
	for i, h := range headers {
		maxLens[i] = len(h)
	}
	for r, row := range rows {
		values := row.values
		if g.multi {
			values = append(values, row.instance)
		}
		for colIdx, val := range values {
			cell, _ := excelize.CoordinatesToCellName(colIdx+1, r+2)
			_ = g.file.SetCellValue(sheet, cell, val)
			style := g.dataCellStyle
			switch colIdx {
			case linkCol:
				if isWebURL(row.url) {
					_ = g.file.SetCellHyperLink(sheet, cell, row.url, "External")
					style = g.hyperlinkStyle
				}
			case sevCol:
				style = g.severityStyle(row.severity)
			}
			_ = g.file.SetCellStyle(sheet, cell, cell, style)
			for _, line := range strings.Split(fmt.Sprintf("%v", val), "\n") {
				if len(line) > maxLens[colIdx] {
					maxLens[colIdx] = len(line)
				}
			}
		}
	}
	g.finishSheet(sheet, len(headers), len(rows))
	g.applyColumnWidths(sheet, maxLens)
	return nil
}

func (g *XLSXReportGenerator) buildCredentialAndGroupSheets(report *audit.AuditReport) error {
	keys := make([]xlsxRow, 0, len(report.DeployKeyFindings))
	for _, f := range report.DeployKeyFindings {
		keys = append(keys, xlsxRow{
			values:   []any{f.ProjectID, f.ProjectPath, f.ProjectStatus, f.ProjectWebURL, f.KeyTitle, f.Fingerprint, boolToYesNo(f.CanPush), f.CreatedAt, f.AgeDays, f.ExpiresAt, string(f.Severity), f.Details, f.Remediation, audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus)},
			severity: f.Severity, url: f.ProjectWebURL, instance: f.Instance,
		})
	}
	if err := g.buildFindingsSheet("Deploy Keys", []string{"Project ID", "Project Path", "Project State", "Project URL", "Key Title", "Fingerprint", "Can Push", "Created", "Age (days)", "Expires", "Status", "Details", "Remediation", "Severity Adjustment"}, 3, 10, keys); err != nil {
		return err
	}

	tokens := make([]xlsxRow, 0, len(report.DeployTokenFindings))
	for _, f := range report.DeployTokenFindings {
		expires := f.ExpiresAt
		if expires == "" {
			expires = "Never"
		}
		tokens = append(tokens, xlsxRow{
			values:   []any{f.OwnerType, f.OwnerID, f.OwnerPath, f.OwnerWebURL, f.TokenName, f.Username, strings.Join(f.Scopes, ", "), expires, boolToYesNo(f.Expired), string(f.Severity), f.Details, f.Remediation, audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus)},
			severity: f.Severity, url: f.OwnerWebURL, instance: f.Instance,
		})
	}
	if err := g.buildFindingsSheet("Deploy Tokens", []string{"Owner Type", "Owner ID", "Owner Path", "Owner URL", "Token Name", "Username", "Scopes", "Expires", "Expired", "Status", "Details", "Remediation", "Severity Adjustment"}, 3, 9, tokens); err != nil {
		return err
	}

	if err := g.buildAccessTokensSheet(report); err != nil {
		return err
	}

	groups := make([]xlsxRow, 0, len(report.GroupSettingFindings))
	for _, f := range report.GroupSettingFindings {
		groups = append(groups, xlsxRow{
			values:   []any{f.GroupID, f.GroupPath, f.GroupWebURL, f.Visibility, boolToYesNo(f.RequireTwoFactorAuth), f.ProjectCreationLevel, f.SubGroupCreationLevel, string(f.Severity), f.Details, f.Remediation},
			severity: f.Severity, url: f.GroupWebURL, instance: f.Instance,
		})
	}
	return g.buildFindingsSheet("Group Settings", []string{"Group ID", "Group Path", "Group URL", "Visibility", "2FA Required", "Project Creation", "Subgroup Creation", "Status", "Details", "Remediation"}, 2, 7, groups)
}

// buildAccessTokensSheet writes one row per active access token, followed
// by the token checks that could not run.
func (g *XLSXReportGenerator) buildAccessTokensSheet(report *audit.AuditReport) error {
	rows := make([]xlsxRow, 0, len(report.AccessTokenFindings)+len(report.AccessTokensNotChecked))
	for _, f := range report.AccessTokenFindings {
		expires, lastUsed := f.ExpiresAt, f.LastUsedAt
		if expires == "" {
			expires = "Never"
		}
		if lastUsed == "" {
			lastUsed = "Never"
		}
		url := f.ResourceWebURL
		if f.TokenType == audit.AccessTokenPersonal {
			url = f.UserWebURL
		}
		rows = append(rows, xlsxRow{
			values:   []any{f.TokenType, f.Owner(), url, f.TokenName, f.TokenID, f.UserID, f.AccessRoleName, strings.Join(f.Scopes, ", "), f.CreatedAt, lastUsed, expires, string(f.Severity), f.Details, f.Remediation, audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus)},
			severity: f.Severity, url: url, instance: f.Instance,
		})
	}
	for _, sk := range report.AccessTokensNotChecked {
		rows = append(rows, xlsxRow{
			values:   []any{sk.TokenType, "", "", "", "", "", "", "", "", "", "", "NOT CHECKED", sk.Reason, "Run the audit with an administrator token to check personal access tokens", ""},
			severity: audit.SeverityInfo, instance: sk.Instance,
		})
	}
	return g.buildFindingsSheet("Access Tokens", []string{"Token Type", "Owner", "Owner URL", "Token Name", "Token ID", "User ID", "Role", "Scopes", "Created", "Last Used", "Expires", "Status", "Details", "Remediation", "Severity Adjustment"}, 2, 11, rows)
}

// buildPolicyDriftSheet writes one row per resource and policy section,
// PASS rows included as evidence, followed by the sections that were not
// checked.
func (g *XLSXReportGenerator) buildPolicyDriftSheet(report *audit.AuditReport) error {
	rows := make([]xlsxRow, 0, len(report.PolicyDriftFindings)+len(report.PolicyDriftNotChecked))
	for _, f := range report.PolicyDriftFindings {
		rows = append(rows, xlsxRow{
			values:   []any{f.ResourceType, f.ResourceID, f.ResourcePath, f.ResourceWebURL, f.ProjectStatus, f.Section, string(f.Severity), strings.Join(f.Changes, "\n"), f.Details, f.Remediation, audit.SeverityAdjustmentReason(f.OriginalSeverity, f.ProjectStatus)},
			severity: f.Severity, url: f.ResourceWebURL, instance: f.Instance,
		})
	}
	for _, sk := range report.PolicyDriftNotChecked {
		rows = append(rows, xlsxRow{
			values:   []any{"", "", "", "", "", sk.Section, "NOT CHECKED", "", sk.Reason, "", ""},
			severity: audit.SeverityInfo, instance: sk.Instance,
		})
	}
	return g.buildFindingsSheet("Policy Drift", []string{"Resource Type", "Resource ID", "Resource Path", "Resource URL", "Project State", "Section", "Status", "Differences", "Details", "Remediation", "Severity Adjustment"}, 3, 6, rows)
}

// buildInstanceUsersSheet writes one row per instance user to review
// (administrators, external users and users without 2FA), followed by a
// "Not checked" row for each instance the module could not check.
func (g *XLSXReportGenerator) buildInstanceUsersSheet(report *audit.AuditReport) error {
	rows := make([]xlsxRow, 0, len(report.InstanceUserFindings)+len(report.ModulesNotChecked))
	for _, f := range report.InstanceUserFindings {
		rows = append(rows, xlsxRow{
			values:   []any{f.UserID, f.Username, f.Name, f.Email, f.WebURL, boolToYesNo(f.IsAdmin), boolToYesNo(f.IsExternal), f.TwoFactorLabel(), f.AccountType, f.State, f.LastActivityOn, f.LastSignInAt, f.CreatedAt, string(f.Severity), f.Details, f.Remediation},
			severity: f.Severity, url: f.WebURL, instance: f.Instance,
		})
	}
	for _, sk := range report.ModulesNotChecked {
		if sk.Module != string(audit.ModuleInstanceUsers) {
			continue
		}
		rows = append(rows, xlsxRow{
			values:   []any{"", "", "", "", "", "", "", "", "", "", "", "", "", "NOT CHECKED", sk.Reason, ""},
			severity: audit.SeverityInfo, instance: sk.Instance,
		})
	}
	return g.buildFindingsSheet("Instance Users", []string{"User ID", "Username", "Name", "Email", "Profile URL", "Administrator", "External", "2FA Enabled", "Account Type", "State", "Last Activity", "Last Sign-in", "Created", "Status", "Details", "Remediation"}, 4, 13, rows)
}

// buildAuditErrorsSheet lists the module checks that failed on a project or
// group. Their findings are missing from the other sheets, so the sheet sits
// next to the Executive Summary. It is left out when every check finished.
func (g *XLSXReportGenerator) buildAuditErrorsSheet(report *audit.AuditReport) error {
	if len(report.AuditErrors) == 0 {
		return nil
	}
	rows := make([]xlsxRow, 0, len(report.AuditErrors))
	for _, e := range report.AuditErrors {
		rows = append(rows, xlsxRow{
			values:   []any{e.ResourceType, e.ResourceID, e.ResourcePath, e.ResourceWebURL, e.Module, "ERROR", e.Error},
			severity: audit.SeverityHigh, url: e.ResourceWebURL, instance: e.Instance,
		})
	}
	return g.buildFindingsSheet("Audit Errors", []string{"Resource Type", "Resource ID", "Resource Path", "Resource URL", "Module", "Status", "Error"}, 3, 5, rows)
}

// membershipTypeLabel describes how a member holds their project role, and
// for inherited members names the group that grants it when known.
func membershipTypeLabel(f audit.UserAccessFinding) string {
	memType := f.MembershipType
	if memType == "" {
		if f.IsDirect {
			memType = "Direct (Project)"
		} else {
			memType = "Inherited (Group)"
		}
	}
	if !f.IsDirect && f.SourceGroupPath != "" {
		memType = fmt.Sprintf("Inherited (Group: %s)", f.SourceGroupPath)
	}
	return memType
}

// noCodeOwnersFile reports whether the finding's branch is known to have no
// CODEOWNERS file, so disabled code owner approval has no effect there.
func noCodeOwnersFile(f audit.ProtectedBranchFinding) bool {
	return f.CodeOwnersFilePresent != nil && !*f.CodeOwnersFilePresent
}
