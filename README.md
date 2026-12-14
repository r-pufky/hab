# hab
User friendly HomelAB with minimal configuration.

Single local binary. No cloud dependencies or insane virtual environment
dependencies. Simple and easy for the home user.

:warning:
Currently under early active development.

# Background
A specific group of homelab setups want more control over deployments without
the need to run massive scale tooling that are cloud/enterprise scale first.

terraform/opentofu:
* Cloud-first; expects encryption to happen on cloud stores. Local encryption
  is a second-class citizen that works but is clunky and overkill for most
  setups.
* Forces containers to destroy/recreate instead of an in-place update. This
  destroys existing mountpoints.

Kubernetes:
* Overly complicated and adds many layers of complexity instead of simple
  deployments to get VM's and Containers "just running".

Ansible:
* Tasks are very write-heavy to target machines; and muddle the line of
  infrastructure deployments versus machine orchestration.

Hab intends to manage a base proxmox cluster via API calls without direct SSH
access to setup and deploy base VM/LXC containers which can then be managed
with standard management tools.

``` bash
go build

./hab -h
```
