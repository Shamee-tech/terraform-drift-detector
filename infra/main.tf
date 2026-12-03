# --------------------------------------------------
# 1. Discover available Availability Zones
# --------------------------------------------------

data "aws_availability_zones" "available" {
  state = "available"
}

# --------------------------------------------------
# 2. Create our VPC
# --------------------------------------------------

resource "aws_vpc" "drift_detection" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name        = "drift-detection-vpc"
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

# --------------------------------------------------
# 3. Create an Internet Gateway
# --------------------------------------------------

resource "aws_internet_gateway" "drift_detection" {
  vpc_id = aws_vpc.drift_detection.id

  tags = {
    Name        = "drift-detection-igw"
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

# --------------------------------------------------
# 4. Create a public subnet
# --------------------------------------------------

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.drift_detection.id
  cidr_block              = var.public_subnet_cidr
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true

  tags = {
    Name        = "drift-detection-public-subnet"
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
    Type        = "Public"
  }
}

# --------------------------------------------------
# 5. Create a public route table
# --------------------------------------------------

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.drift_detection.id

  tags = {
    Name        = "drift-detection-public-rt"
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

# --------------------------------------------------
# 6. Create a route to the internet
# --------------------------------------------------

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.drift_detection.id
}

# --------------------------------------------------
# 7. Associate the public subnet with the route table
# --------------------------------------------------

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}