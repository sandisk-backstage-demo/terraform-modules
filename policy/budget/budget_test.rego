package budget

import rego.v1

limits := {"dev": 300, "staging": 600, "prod": 1500}

test_dev_under_budget_passes if {
	count(deny) == 0 with input as {"currency": "USD", "totalMonthlyCost": "186.42"}
		with data.request_environment as "dev"
		with data.budget_limits as limits
}

test_dev_at_budget_passes if {
	count(deny) == 0 with input as {"totalMonthlyCost": "300"}
		with data.request_environment as "dev"
		with data.budget_limits as limits
}

test_dev_over_budget_fails if {
	deny["Estimated monthly cost $412.45 is over the dev limit of $300"] with input as {"currency": "USD", "totalMonthlyCost": "412.45"}
		with data.request_environment as "dev"
		with data.budget_limits as limits
}

test_prod_uses_prod_limit if {
	count(deny) == 0 with input as {"totalMonthlyCost": "412.45"}
		with data.request_environment as "prod"
		with data.budget_limits as limits
}

test_prod_over_budget_fails if {
	count(deny) == 1 with input as {"totalMonthlyCost": "1600.00"}
		with data.request_environment as "prod"
		with data.budget_limits as limits
}
