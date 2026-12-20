packer {
  required_plugins {
    digitalocean = {
      source  = "github.com/digitalocean/digitalocean"
      version = "~> 1.0"
    }
    vultr = {
      source  = "github.com/vultr/vultr"
      version = "~> 2.7"
    }
  }
}

variable "digitalocean_token" {
  type      = string
  default   = env("DIGITALOCEAN_TOKEN")
  sensitive = true
}

variable "vultr_api_key" {
  type      = string
  default   = env("VULTR_API_KEY")
  sensitive = true
}

variable "ref" {
  type    = string
  default = "main"
}

variable "vultr_os_id" {
  type    = number
  default = 0
}

source "digitalocean" "myctx" {
  api_token     = var.digitalocean_token
  image         = "ubuntu-24-04-x64"
  region        = "nyc3"
  size          = "s-2vcpu-4gb"
  snapshot_name = "myctx-{{timestamp}}"
  ssh_username  = "root"
}

source "vultr" "myctx" {
  api_key              = var.vultr_api_key
  os_id                = var.vultr_os_id
  region_id            = "ewr"
  plan_id              = "vc2-2c-4gb"
  snapshot_description = "myctx-{{timestamp}}"
  ssh_username         = "root"
}

build {
  sources = ["source.digitalocean.myctx", "source.vultr.myctx"]
  provisioner "shell" {
    environment_vars = ["MYCTX_REF=${var.ref}"]
    script           = "${path.root}/../hetzner/apps/hetzner/myctx/scripts/install.sh"
  }
}
