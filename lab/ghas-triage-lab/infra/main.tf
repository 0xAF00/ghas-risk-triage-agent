# Infraestructura del laboratorio con malas configuraciones A PROPÓSITO para probar los buscadores de IaC.
# NO SE DESPLIEGA: solo existe para que Checkov la analice. Nombres y valores ficticios.
terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
  }
}

provider "azurerm" {
  features {}
}

resource "azurerm_resource_group" "lab" {
  name     = "rg-ghas-triage-lab-ficticio"
  location = "eastus2"
}

# Acceso público al blob, TLS 1.0 y tráfico HTTP permitido.
resource "azurerm_storage_account" "datos" {
  name                            = "stlabclientesficticio"
  resource_group_name             = azurerm_resource_group.lab.name
  location                        = azurerm_resource_group.lab.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_0"
  https_traffic_only_enabled      = false
  allow_nested_items_to_be_public = true
  public_network_access_enabled   = true
}

# SSH y RDP abiertos a internet.
resource "azurerm_network_security_group" "app" {
  name                = "nsg-lab-app"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name

  security_rule {
    name                       = "ssh-abierto"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "rdp-abierto"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "3389"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

# Key Vault sin protección de purga y con red pública abierta.
data "azurerm_client_config" "actual" {}

resource "azurerm_key_vault" "lab" {
  name                          = "kv-lab-ficticio"
  location                      = azurerm_resource_group.lab.location
  resource_group_name           = azurerm_resource_group.lab.name
  tenant_id                     = data.azurerm_client_config.actual.tenant_id
  sku_name                      = "standard"
  purge_protection_enabled      = false
  public_network_access_enabled = true
}
