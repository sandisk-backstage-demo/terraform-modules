package main

import rego.v1

rds_test_plan(after_values) := {"resource_changes": [{
	"address": "aws_db_instance.this",
	"type": "aws_db_instance",
	"change": {"actions": ["create"], "after": after_values},
}]}

rds_test_good := {
	"instance_class": "db.t4g.micro",
	"publicly_accessible": false,
	"storage_encrypted": true,
}

rds_test_denies(after_values) := {m |
	some m in deny with input as rds_test_plan(after_values)
	startswith(m, "aws_db_instance.this:")
}

test_rds_compliant_passes if {
	count(rds_test_denies(rds_test_good)) == 0
}

test_rds_unapproved_class_denied if {
	msgs := rds_test_denies(object.union(rds_test_good, {"instance_class": "db.r6g.large"}))
	"aws_db_instance.this: instance class \"db.r6g.large\" is not approved. Allowed: db.t4g.micro, db.t4g.small" in msgs
}

test_rds_public_denied if {
	msgs := rds_test_denies(object.union(rds_test_good, {"publicly_accessible": true}))
	"aws_db_instance.this: publicly_accessible must not be true. Allowed: false" in msgs
}

test_rds_unencrypted_denied if {
	msgs := rds_test_denies(object.union(rds_test_good, {"storage_encrypted": false}))
	"aws_db_instance.this: storage_encrypted must be true. Allowed: true" in msgs
}
