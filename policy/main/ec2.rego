package main

import rego.v1

# EC2 guardrails (guide section 7, Phase 4 step 2; contract section 3.4).
# - instance_type must be in data.approved_ec2_types
# - ami must be a golden AMI from data.approved_amis (run-time policy-data.json)
# - associate_public_ip_address must not be true

deny contains msg if {
	some rc in changes_of_type("aws_instance")
	instance_type := object.get(after(rc), "instance_type", "")
	not in_list(instance_type, data.approved_ec2_types)
	msg := format_msg(rc, sprintf("instance type %q is not approved", [instance_type]), data.approved_ec2_types)
}

deny contains msg if {
	some rc in changes_of_type("aws_instance")
	ami := object.get(after(rc), "ami", "")
	not in_list(ami, ec2_approved_amis)
	msg := format_msg(rc, sprintf("AMI %q is not a golden AMI", [ami]), ec2_approved_amis)
}

# Golden AMI list from the run-time policy-data.json; empty (deny all) if absent.
default ec2_approved_amis := []

ec2_approved_amis := data.approved_amis

deny contains msg if {
	some rc in changes_of_type("aws_instance")
	after(rc).associate_public_ip_address == true
	msg := format_msg(rc, "associate_public_ip_address must not be true", [false])
}
