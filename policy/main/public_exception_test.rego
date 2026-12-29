package main

import rego.v1

pub_tags := {"exposure": "public"}

lb(internal, tags) := {"resource_changes": [{"address": "aws_lb.this", "type": "aws_lb", "change": {"actions": ["create"], "after": {"internal": internal, "tags_all": tags}}}]}

rule(port, tags) := {"resource_changes": [{"address": "aws_vpc_security_group_ingress_rule.r", "type": "aws_vpc_security_group_ingress_rule", "change": {"actions": ["create"], "after": {"cidr_ipv4": "0.0.0.0/0", "from_port": port, "to_port": port, "tags_all": tags}}}]}

lb_msgs(ds) := {m | some m in ds; contains(m, "internet-facing")}

ing_msgs(ds) := {m | some m in ds; contains(m, "0.0.0.0/0")}

test_public_lb_with_tag_allowed if {
	count(lb_msgs(deny)) == 0 with input as lb(false, pub_tags)
}

test_public_lb_without_tag_denied if {
	count(lb_msgs(deny)) == 1 with input as lb(false, {})
}

test_public_lb_denied_when_exception_off if {
	count(lb_msgs(deny)) == 1 with input as lb(false, pub_tags) with data.public_web_exception.enabled as false
}

test_https_from_anywhere_with_tag_allowed if {
	count(ing_msgs(deny)) == 0 with input as rule(443, pub_tags)
}

test_ssh_from_anywhere_with_tag_still_denied if {
	count(ing_msgs(deny)) == 1 with input as rule(22, pub_tags)
}
