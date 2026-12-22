package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidateApprovalRuleBranches(t *testing.T) {
	cases := map[string]struct {
		rule ApprovalRuleConfig
		want string
	}{
		"no scope":             {ApprovalRuleConfig{}, ""},
		"names and ids":        {ApprovalRuleConfig{ProtectedBranchNames: []string{"main"}, ProtectedBranchIDs: []int64{1}}, ""},
		"default":              {ApprovalRuleConfig{DefaultBranchOnly: new(true)}, ""},
		"default off + names":  {ApprovalRuleConfig{DefaultBranchOnly: new(false), ProtectedBranchNames: []string{"main"}}, ""},
		"blank name":           {ApprovalRuleConfig{ProtectedBranchNames: []string{" "}}, "cannot be empty"},
		"bad id":               {ApprovalRuleConfig{ProtectedBranchIDs: []int64{0}}, "must be positive"},
		"default + names":      {ApprovalRuleConfig{DefaultBranchOnly: new(true), ProtectedBranchNames: []string{"main"}}, "only one of"},
		"default + protected":  {ApprovalRuleConfig{DefaultBranchOnly: new(true), AppliesToAllProtectedBranches: new(true)}, "only one of"},
		"all protected + name": {ApprovalRuleConfig{AppliesToAllProtectedBranches: new(true), ProtectedBranchNames: []string{"main"}}, "only one of"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.rule.Name, tc.rule.ApprovalsRequired, tc.rule.UserIDs = "Review", 1, []int64{1}
			var errs ValidationErrors
			validateApprovalRules(&ApprovalRulesConfig{Rules: []ApprovalRuleConfig{tc.rule}}, "policies.approval_rules", &errs)
			if tc.want == "" {
				assert.Empty(t, errs)
				return
			}
			assert.Len(t, errs, 1)
			assert.Contains(t, errs.Error(), tc.want)
		})
	}
}
