package main

import rego.v1

ec2_test_ami := "ami-0123456789abcdef0"

ec2_test_plan(after_values) := {"resource_changes": [{
	"address": "aws_instance.this",
	"type": "aws_instance",
	"change": {"actions": ["create"], "after": after_values},
}]}

ec2_test_good := {
	"instance_type": "t3a.medium",
	"ami": ec2_test_ami,
	"associate_public_ip_address": false,
}

ec2_test_denies(after_values) := {m |
	some m in deny with input as ec2_test_plan(after_values)
		with data.approved_amis as [ec2_test_ami]
	startswith(m, "aws_instance.this:")
}

test_ec2_compliant_passes if {
	count(ec2_test_denies(ec2_test_good)) == 0
}

test_ec2_t3_2xlarge_denied if {
	msgs := ec2_test_denies(object.union(ec2_test_good, {"instance_type": "t3.2xlarge"}))
	"aws_instance.this: instance type \"t3.2xlarge\" is not approved. Allowed: t3a.medium, t3a.large" in msgs
}

test_ec2_unapproved_ami_denied if {
	msgs := ec2_test_denies(object.union(ec2_test_good, {"ami": "ami-0fffffffffffffff0"}))
	"aws_instance.this: AMI \"ami-0fffffffffffffff0\" is not a golden AMI. Allowed: ami-0123456789abcdef0" in msgs
}

test_ec2_public_ip_denied if {
	msgs := ec2_test_denies(object.union(ec2_test_good, {"associate_public_ip_address": true}))
	"aws_instance.this: associate_public_ip_address must not be true. Allowed: false" in msgs
}

test_ec2_delete_ignored if {
	plan := {"resource_changes": [{
		"address": "aws_instance.this",
		"type": "aws_instance",
		"change": {"actions": ["delete"], "after": null},
	}]}
	msgs := {m | some m in deny with input as plan with data.approved_amis as [ec2_test_ami]; startswith(m, "aws_instance.this:")}
	count(msgs) == 0
}
