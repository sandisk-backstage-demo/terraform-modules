package main

import rego.v1

# Shared helpers for every rule in package main.
# Data comes from policy/data/limits.json (loaded at the data root, e.g.
# data.approved_ec2_types) plus the run-time policy-data.json
# (data.approved_amis, data.request_environment).

# changed(rc) is true when the planned change creates or updates the resource.
changed(rc) if {
	some action in rc.change.actions
	action in {"create", "update"}
}

# changes_of_type(t) is the set of resource_changes of type t that are
# being created or updated.
changes_of_type(t) := {rc |
	some rc in input.resource_changes
	rc.type == t
	changed(rc)
}

# changed_resources is the set of every resource_change being created or updated.
changed_resources := {rc |
	some rc in input.resource_changes
	changed(rc)
}

# after(rc) is the planned state of the resource after the change ({} if absent).
after(rc) := object.get(rc.change, "after", {})

# in_list(value, list) is true when value is an element of list.
in_list(value, list) if {
	some item in list
	item == value
}

# fmt_list(list) renders a list as "a, b, c" for stage-readable messages.
fmt_list(list) := concat(", ", [sprintf("%v", [x]) | some x in list])

# format_msg(rc, problem, allowed) builds "<address>: <problem>. Allowed: <list>".
format_msg(rc, problem, allowed) := sprintf("%s: %s. Allowed: %s", [rc.address, problem, fmt_list(allowed)])
