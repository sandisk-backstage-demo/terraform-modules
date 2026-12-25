package main

import rego.v1

# aws_ecs_task_definition: "cpu/memory" must be an approved Fargate size (guide 3.4).

deny contains msg if {
	some rc in changes_of_type("aws_ecs_task_definition")
	size := sprintf("%v/%v", [after(rc).cpu, after(rc).memory])
	not in_list(size, data.approved_ecs_sizes)
	msg := format_msg(rc, sprintf("task size %q (cpu/memory) is not approved", [size]), data.approved_ecs_sizes)
}
