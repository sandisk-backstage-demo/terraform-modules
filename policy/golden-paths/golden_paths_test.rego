package main

import rego.v1

# Golden-path plan samples: one compliant and one or more non-compliant plan per
# template (aws-ec2-governed, aws-ecs-api, aws-eks-cluster). The plans live in
# samples/<case>/plan.json and are loaded as data.samples.<case> by
#   conftest verify -p policy/main -p policy/budget -p policy/golden-paths -d policy/data -d policy/golden-paths
# Each test compares the full deny set, so a new false positive also fails it.

gp_denies(plan) := msgs if {
	msgs := deny with input as plan
		with data.approved_amis as ["ami-0123456789abcdef0"]
		with data.request_environment as "dev"
}

test_golden_path_ec2_compliant_passes if {
	count(gp_denies(data.samples.ec2_compliant)) == 0
}

test_golden_path_ec2_noncompliant_denied if {
	gp_denies(data.samples.ec2_noncompliant) == {
		"module.ec2.aws_instance.this: AMI \"ami-0fffffffffffffff0\" is not a golden AMI. Allowed: ami-0123456789abcdef0",
		"module.ec2.aws_instance.this: associate_public_ip_address must not be true. Allowed: false",
		"module.ec2.aws_instance.this: instance type \"t3.2xlarge\" is not approved. Allowed: t3a.medium, t3a.large",
	}
}

gp_ec2_taggable := [
	"module.ec2.aws_iam_role.this",
	"module.ec2.aws_iam_instance_profile.this",
	"module.ec2.aws_security_group.this",
	"module.ec2.aws_vpc_security_group_egress_rule.all",
	"module.ec2.aws_instance.this",
]

test_golden_path_ec2_bad_tags_denied if {
	expected := {msg |
		some addr in gp_ec2_taggable
		some msg in [
			sprintf("%s: required tag \"department_number\" is missing. Allowed: owner, business_unit, department_name, application, department_number, environment", [addr]),
			sprintf("%s: tag application value \"Build_Agents\" does not match the required pattern. Allowed: ^[a-z][a-z0-9-]{1,30}$", [addr]),
		]
	}
	gp_denies(data.samples.ec2_bad_tags) == expected
}

test_golden_path_ecs_compliant_passes if {
	count(gp_denies(data.samples.ecs_compliant)) == 0
}

test_golden_path_ecs_noncompliant_denied if {
	gp_denies(data.samples.ecs_noncompliant) == {
		"module.app.aws_db_instance.this: instance class \"db.r6g.large\" is not approved. Allowed: db.t4g.micro, db.t4g.small",
		"module.app.aws_db_instance.this: publicly_accessible must not be true. Allowed: false",
		"module.app.aws_db_instance.this: storage_encrypted must be true. Allowed: true",
		"module.app.aws_ecs_task_definition.this: task size \"1024/2048\" (cpu/memory) is not approved. Allowed: 256/512, 512/1024",
		"module.app.aws_lb.this: load balancer is internet-facing (internal = false). Allowed: internal = true",
		"module.app.aws_vpc_security_group_ingress_rule.alb_https: ingress from 0.0.0.0/0 is not allowed. Allowed: any CIDR except 0.0.0.0/0",
	}
}

test_golden_path_eks_compliant_passes if {
	count(gp_denies(data.samples.eks_compliant)) == 0
}

gp_eks_ng := "module.eks.module.eks.module.eks_managed_node_group[\"default\"].aws_eks_node_group.this[0]"

test_golden_path_eks_noncompliant_denied if {
	gp_denies(data.samples.eks_noncompliant) == {
		"module.eks.module.eks.aws_security_group_rule.node[\"ingress_ssh_anywhere\"]: ingress from 0.0.0.0/0 on port 22 is not allowed. Allowed: any CIDR except 0.0.0.0/0",
		sprintf("%s: max_size 6 is above the limit of 4 nodes. Allowed: 2 to 4 nodes", [gp_eks_ng]),
		sprintf("%s: min_size 1 is below the minimum of 2 nodes. Allowed: 2 to 4 nodes", [gp_eks_ng]),
		sprintf("%s: node instance type \"m6i.4xlarge\" is not approved. Allowed: m6i.large, m6i.xlarge", [gp_eks_ng]),
	}
}

# Budget guardrail case (4 x m6i.xlarge): the plan policy allows it, only the
# budget check blocks it (see budget_golden_paths_test.rego).
test_golden_path_eks_budget_denied_plan_passes_policy if {
	count(gp_denies(data.samples.eks_budget_denied)) == 0
}
