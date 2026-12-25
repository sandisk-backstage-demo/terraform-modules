package main

import rego.v1

# Network exposure: no ingress from denied CIDRs (0.0.0.0/0) and no
# internet-facing load balancers.

network_cidr_allowed := [sprintf("any CIDR except %s", [fmt_list(data.denied_ingress_cidrs)])]

deny contains msg if {
	some rc in changes_of_type("aws_vpc_security_group_ingress_rule")
	cidr := after(rc).cidr_ipv4
	in_list(cidr, data.denied_ingress_cidrs)
	msg := format_msg(rc, sprintf("ingress from %s is not allowed", [cidr]), network_cidr_allowed)
}

deny contains msg if {
	some rc in changes_of_type("aws_security_group")
	some rule in object.get(after(rc), "ingress", [])
	some cidr in object.get(rule, "cidr_blocks", [])
	in_list(cidr, data.denied_ingress_cidrs)
	msg := format_msg(rc, sprintf("ingress from %s on port %v is not allowed", [cidr, object.get(rule, "from_port", "any")]), network_cidr_allowed)
}

# Standalone aws_security_group_rule resources (the EKS community module creates
# its cluster and node rules this way); egress rules are ignored.
deny contains msg if {
	some rc in changes_of_type("aws_security_group_rule")
	after(rc).type == "ingress"
	cidrs := object.get(after(rc), "cidr_blocks", [])
	is_array(cidrs)
	some cidr in cidrs
	in_list(cidr, data.denied_ingress_cidrs)
	msg := format_msg(rc, sprintf("ingress from %s on port %v is not allowed", [cidr, object.get(after(rc), "from_port", "any")]), network_cidr_allowed)
}

deny contains msg if {
	some rc in changes_of_type("aws_lb")
	after(rc).internal == false
	msg := format_msg(rc, "load balancer is internet-facing (internal = false)", ["internal = true"])
}
