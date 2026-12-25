package main

import rego.v1

network_change(type, after) := {"resource_changes": [{
	"address": sprintf("module.net.%s.this", [type]),
	"type": type,
	"change": {"actions": ["create"], "after": after},
}]}

test_network_ingress_rule_private_allowed if {
	count(deny) == 0 with input as network_change("aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "10.0.0.0/16"})
}

test_network_ingress_rule_open_denied if {
	deny["module.net.aws_vpc_security_group_ingress_rule.this: ingress from 0.0.0.0/0 is not allowed. Allowed: any CIDR except 0.0.0.0/0"] with input as network_change("aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "0.0.0.0/0"})
}

test_network_security_group_private_allowed if {
	count(deny) == 0 with input as network_change("aws_security_group", {"ingress": [{"from_port": 443, "cidr_blocks": ["10.0.0.0/16"]}]})
}

test_network_security_group_open_denied if {
	deny["module.net.aws_security_group.this: ingress from 0.0.0.0/0 on port 22 is not allowed. Allowed: any CIDR except 0.0.0.0/0"] with input as network_change("aws_security_group", {"ingress": [{"from_port": 22, "cidr_blocks": ["10.0.0.0/16", "0.0.0.0/0"]}]})
}

test_network_sg_rule_private_ingress_allowed if {
	count(deny) == 0 with input as network_change("aws_security_group_rule", {"type": "ingress", "from_port": 443, "cidr_blocks": ["10.0.0.0/16"]})
}

test_network_sg_rule_source_sg_ingress_allowed if {
	count(deny) == 0 with input as network_change("aws_security_group_rule", {"type": "ingress", "from_port": 443, "cidr_blocks": null, "source_security_group_id": "sg-0123"})
}

test_network_sg_rule_open_egress_allowed if {
	count(deny) == 0 with input as network_change("aws_security_group_rule", {"type": "egress", "from_port": 0, "cidr_blocks": ["0.0.0.0/0"]})
}

test_network_sg_rule_open_ingress_denied if {
	deny["module.net.aws_security_group_rule.this: ingress from 0.0.0.0/0 on port 22 is not allowed. Allowed: any CIDR except 0.0.0.0/0"] with input as network_change("aws_security_group_rule", {"type": "ingress", "from_port": 22, "cidr_blocks": ["0.0.0.0/0"]})
}

test_network_internal_lb_allowed if {
	count(deny) == 0 with input as network_change("aws_lb", {"internal": true})
}

test_network_public_lb_denied if {
	deny["module.net.aws_lb.this: load balancer is internet-facing (internal = false). Allowed: internal = true"] with input as network_change("aws_lb", {"internal": false})
}
