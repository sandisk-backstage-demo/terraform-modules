output "instance_id" {
  description = "ID of the EC2 instance."
  value       = aws_instance.this.id
}

output "private_ip" {
  description = "Private IP address of the EC2 instance."
  value       = aws_instance.this.private_ip
}

output "ssm_command" {
  description = "Command that opens a shell on the instance through SSM Session Manager."
  value       = "aws ssm start-session --target ${aws_instance.this.id} --region ${data.aws_region.current.region}"
}
