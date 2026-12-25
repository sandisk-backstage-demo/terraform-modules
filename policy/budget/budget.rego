package budget

import rego.v1

# Input: Infracost JSON (`infracost breakdown --format json`).
# Data: data.budget_limits from policy/data/limits.json and
# data.request_environment from the run-time policy-data.json.

deny contains msg if {
	env := data.request_environment
	limit := data.budget_limits[env]
	cost := to_number(input.totalMonthlyCost)
	cost > limit
	msg := sprintf("Estimated monthly cost $%.2f is over the %s limit of $%v", [cost, env, limit])
}
