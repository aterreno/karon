# HashiCorp Packer template to bake karon-agent into VMware vSphere / ESXi golden Linux images.
# Usage:
#   packer init deploy/vmware/karon-vmware.pkr.hcl
#   packer build -var "vsphere_server=vcenter.corp.internal" -var "karon_server_url=https://karon.internal:8080" deploy/vmware/karon-vmware.pkr.hcl

packer {
  required_plugins {
    vsphere = {
      version = ">= 1.2.0"
      source  = "github.com/hashicorp/vsphere"
    }
  }
}

variable "vsphere_server" {
  type = string
}

variable "vsphere_user" {
  type = string
}

variable "vsphere_password" {
  type      = string
  sensitive = true
}

variable "datacenter" {
  type    = string
  default = "dc-01"
}

variable "cluster" {
  type    = string
  default = "prod-cluster"
}

variable "datastore" {
  type    = string
  default = "vsanDatastore"
}

variable "base_template" {
  type    = string
  default = "ubuntu-24.04-base-template"
}

variable "karon_server_url" {
  type    = string
  default = "https://karon.internal:8080"
}

variable "karon_version" {
  type    = string
  default = "latest"
}

source "vsphere-clone" "karon_golden" {
  vcenter_server      = var.vsphere_server
  username            = var.vsphere_user
  password            = var.vsphere_password
  insecure_connection = false

  datacenter = var.datacenter
  cluster    = var.cluster
  datastore  = var.datastore
  template   = var.base_template
  vm_name    = "karon-enabled-linux-golden"

  convert_to_template = true
  ssh_username        = "packer"
}

build {
  sources = ["source.vsphere-clone.karon_golden"]

  provisioner "shell" {
    inline = [
      "curl -fsSL https://raw.githubusercontent.com/aterreno/karon/main/scripts/install-agent.sh | sudo KARON_VERSION='${var.karon_version}' KARON_SERVER_URL='${var.karon_server_url}' KARON_MODE='systemd' sh",
      "sudo systemctl is-enabled karon-agent",
      "/usr/local/bin/karon-agent --dry-run >/dev/null"
    ]
  }
}
