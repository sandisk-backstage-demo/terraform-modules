package main

import rego.v1

# Pass/fail checks look only at tag messages so other rules in package main
# do not affect these tests.
tags_msgs(msgs) := {m | some m in msgs; contains(m, "tag ")}

tags_test_good := {
	"owner": "amit",
	"business_unit": "Flash",
	"department_name": "Cloud-Infrastructure",
	"application": "smoke-app",
	"department_number": "1001",
	"environment": "dev",
}

tags_test_plan(tags) := {"resource_changes": [{
	"address": "aws_s3_bucket.smoke",
	"type": "aws_s3_bucket",
	"change": {"actions": ["create"], "after": {"bucket": "smoke", "tags_all": tags}},
}]}

test_tags_all_present_passes if {
	count(tags_msgs(deny)) == 0 with input as tags_test_plan(tags_test_good)
}

test_tags_missing_department_number_fails if {
	tags := object.remove(tags_test_good, ["department_number"])
	msgs := deny with input as tags_test_plan(tags)
	"aws_s3_bucket.smoke: required tag \"department_number\" is missing. Allowed: owner, business_unit, department_name, application, department_number, environment" in msgs
}

test_tags_empty_value_fails if {
	tags := object.union(tags_test_good, {"owner": ""})
	msgs := deny with input as tags_test_plan(tags)
	some m in msgs
	contains(m, "required tag \"owner\" is missing")
}

test_tags_value_not_allowed_fails if {
	tags := object.union(tags_test_good, {"business_unit": "Marketing"})
	msgs := deny with input as tags_test_plan(tags)
	"aws_s3_bucket.smoke: tag business_unit value \"Marketing\" is not approved. Allowed: Flash, Storage, Corporate-IT" in msgs
}

test_tags_application_pattern_fails if {
	tags := object.union(tags_test_good, {"application": "Smoke_App"})
	msgs := deny with input as tags_test_plan(tags)
	some m in msgs
	startswith(m, "aws_s3_bucket.smoke: tag application value \"Smoke_App\" does not match the required pattern")
}

test_tags_untaggable_resource_ignored if {
	plan := {"resource_changes": [{
		"address": "aws_iam_role_policy_attachment.x",
		"type": "aws_iam_role_policy_attachment",
		"change": {"actions": ["create"], "after": {"role": "r"}},
	}]}
	count(tags_msgs(deny)) == 0 with input as plan
}
