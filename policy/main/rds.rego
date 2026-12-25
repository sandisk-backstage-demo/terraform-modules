package main

import rego.v1

# RDS guardrails (guide section 7, Phase 4 step 2; contract section 3.4).
# - instance_class must be in data.approved_rds_classes
# - publicly_accessible must not be true
# - storage_encrypted must be true

deny contains msg if {
	some rc in changes_of_type("aws_db_instance")
	instance_class := object.get(after(rc), "instance_class", "")
	not in_list(instance_class, data.approved_rds_classes)
	msg := format_msg(rc, sprintf("instance class %q is not approved", [instance_class]), data.approved_rds_classes)
}

deny contains msg if {
	some rc in changes_of_type("aws_db_instance")
	after(rc).publicly_accessible == true
	msg := format_msg(rc, "publicly_accessible must not be true", [false])
}

deny contains msg if {
	some rc in changes_of_type("aws_db_instance")
	object.get(after(rc), "storage_encrypted", false) != true
	msg := format_msg(rc, "storage_encrypted must be true", [true])
}
