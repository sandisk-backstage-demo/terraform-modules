package main

import rego.v1

ecs_task(cpu, memory) := {"resource_changes": [{
	"address": "module.app.aws_ecs_task_definition.this",
	"type": "aws_ecs_task_definition",
	"change": {"actions": ["create"], "after": {"cpu": cpu, "memory": memory}},
}]}

test_ecs_small_allowed if {
	count(deny) == 0 with input as ecs_task("256", "512")
}

test_ecs_medium_allowed if {
	count(deny) == 0 with input as ecs_task("512", "1024")
}

test_ecs_large_denied if {
	deny["module.app.aws_ecs_task_definition.this: task size \"1024/2048\" (cpu/memory) is not approved. Allowed: 256/512, 512/1024"] with input as ecs_task("1024", "2048")
}

test_ecs_mismatched_pair_denied if {
	count(deny) == 1 with input as ecs_task("256", "1024")
}

test_ecs_delete_ignored if {
	count(deny) == 0 with input as {"resource_changes": [{
		"address": "aws_ecs_task_definition.old",
		"type": "aws_ecs_task_definition",
		"change": {"actions": ["delete"], "after": null},
	}]}
}
