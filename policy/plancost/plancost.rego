package plancost

import rego.v1

# Budget check on the Terraform plan itself (no external pricing service).
# Input: `terraform show -json` plan. Data: data.monthly_prices (policy/data/prices.json),
# data.budget_limits (limits.json) and data.request_environment (run-time policy-data.json).
# Prices are AWS on-demand list prices, us-east-1, Linux; storage and data transfer are not counted.

created(rc) if {
	some a in rc.change.actions
	a == "create"
}

hours := data.monthly_prices.hours_per_month

item_cost(rc) := c if {
	rc.type == "aws_instance"
	c := data.monthly_prices.ec2_hourly[rc.change.after.instance_type] * hours
}

item_cost(rc) := c if {
	rc.type == "aws_db_instance"
	c := data.monthly_prices.rds_hourly[rc.change.after.instance_class] * hours
}

item_cost(rc) := c if {
	rc.type == "aws_eks_cluster"
	c := data.monthly_prices.eks_cluster_monthly
}

item_cost(rc) := c if {
	rc.type == "aws_lb"
	c := data.monthly_prices.alb_monthly
}

item_cost(rc) := c if {
	rc.type == "aws_eks_node_group"
	t := rc.change.after.instance_types[0]
	n := rc.change.after.scaling_config[0].desired_size
	c := data.monthly_prices.ec2_hourly[t] * n * hours
}

item_cost(rc) := c if {
	rc.type == "aws_ecs_service"
	td := [r | some r in input.resource_changes; r.type == "aws_ecs_task_definition"][0]
	vcpu := to_number(td.change.after.cpu) / 1024
	gb := to_number(td.change.after.memory) / 1024
	c := ((vcpu * data.monthly_prices.fargate_vcpu_hourly) + (gb * data.monthly_prices.fargate_gb_hourly)) * hours * rc.change.after.desired_count
}

monthly_cost := sum([c | some rc in input.resource_changes; created(rc); c := item_cost(rc)])

deny contains msg if {
	env := data.request_environment
	limit := data.budget_limits[env]
	monthly_cost > limit
	msg := sprintf("Estimated monthly cost $%.2f is over the %s limit of $%v", [monthly_cost, env, limit])
}

# Shown in the PR comment as information.
warn contains msg if {
	monthly_cost > 0
	msg := sprintf("Estimated monthly cost: $%.2f (list prices, compute only)", [monthly_cost])
}
