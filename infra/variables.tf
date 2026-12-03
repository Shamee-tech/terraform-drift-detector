variable "aws_region" {
  description = "AWS region for the drift detection lab"
  type        = string
  default     = "ap-south-1"
}

variable "project_name" {
  description = "Project name used for resource tagging"
  type        = string
  default     = "Terraform-Drift-Detection"
}

variable "environment" {
  description = "Environment name"
  type        = string
  default     = "Lab"
}

variable "vpc_cidr" {
  description = "CIDR range for our VPC"
  type        = string
  default     = "10.0.0.0/16"
}

variable "public_subnet_cidr" {
  description = "CIDR range for our public subnet"
  type        = string
  default     = "10.0.1.0/24"
}

variable "ssh_allowed_cidr" {
  description = "Trusted public IP allowed to access EC2 via SSH"
  type        = string
  default     = "103.42.196.95/32"
}
# --------------------------------------------------
# EC2 Configuration
# --------------------------------------------------

variable "ec2_instance_type" {
  description = "Instance type for the drift detection lab"
  type        = string
  default     = "t3.micro"
}

variable "ec2_root_volume_size" {
  description = "Root EBS volume size in GB"
  type        = number
  default     = 8
}

variable "ec2_associate_public_ip" {
  description = "Whether to assign a public IPv4 address to EC2"
  type        = bool
  default     = true
}