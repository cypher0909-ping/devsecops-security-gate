
variable "aws_region" {
  description = "AWS deployment region"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Project resource name"
  type        = string
  default     = "devsecops"
}

variable "container_name" {
  description = "Application container name"
  type        = string
  default     = "devsecops-app"
}

variable "container_port" {
  description = "Application container port"
  type        = number
  default     = 5000
}

variable "image_tag" {
  description = "Docker image tag for deployment"
  type        = string
  default     = "initial"
}

variable "desired_count" {
  description = "Number of running ECS tasks"
  type        = number
  default     = 0
}
