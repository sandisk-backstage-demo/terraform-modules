package main

import rego.v1

# Pass/fail checks look only at region messages so other rules in package main
# do not affect these tests.
region_msgs(msgs) := {m | some m in msgs; contains(m, "region")}

region_test_plan(provider_region, resource_region) := {
	"configuration": {"provider_config": {"aws": {
		"name": "aws",
		"expressions": {"region": {"constant_value": provider_region}},
	}}},
	"resource_changes": [{
		"address": "aws_s3_bucket.smoke",
		"type": "aws_s3_bucket",
		"change": {
			"actions": ["create"],
			"after": {"bucket": "smoke", "region": resource_region},
		},
	}],
}

test_region_approved_passes if {
	count(region_msgs(deny)) == 0 with input as region_test_plan("us-east-1", "us-east-1")
		with data.approved_region as "us-east-1"
}

test_region_provider_not_approved_fails if {
	msgs := deny with input as region_test_plan("us-west-2", "us-west-2")
		with data.approved_region as "us-east-1"
	"provider.aws: region \"us-west-2\" is not approved. Allowed: us-east-1" in msgs
}

test_region_resource_not_approved_fails if {
	msgs := deny with input as region_test_plan("us-east-1", "eu-west-1")
		with data.approved_region as "us-east-1"
	"aws_s3_bucket.smoke: region \"eu-west-1\" is not approved. Allowed: us-east-1" in msgs
}

test_region_deleted_resource_ignored if {
	plan := {"resource_changes": [{
		"address": "aws_s3_bucket.old",
		"type": "aws_s3_bucket",
		"change": {"actions": ["delete"], "after": null},
	}]}
	count(region_msgs(deny)) == 0 with input as plan
		with data.approved_region as "us-east-1"
}
