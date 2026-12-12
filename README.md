<p align="center">
  <img src="portguard-logo.svg" alt="PortGuard logo" width="620">
</p>

# PortGuard

PortGuard is a small Windows PowerShell utility for reviewing local listening ports and managing inbound rules in Windows Defender Firewall.

It lists listening TCP ports and UDP endpoints, their local addresses, and the owning process when Windows can identify it. You can then choose to add an inbound **block** or **allow** rule for a specific TCP or UDP port. It does not change anything until you choose an action and type `YES` to confirm.

## Requirements

- Windows 10 or 11
- Windows PowerShell 5.1 or PowerShell 7
- Administrator rights only when adding or changing firewall rules

## Run

1. Download or clone this repository.
2. Open PowerShell in the project folder and run:

   ```powershell
   .\PortGuard.ps1
   ```

3. Choose **1** to review ports. For a firewall change, reopen PowerShell using **Run as administrator**, run the script again, choose **2** to block inbound traffic or **3** to allow inbound traffic, select TCP or UDP, and confirm.

If PowerShell's execution policy prevents running the script, review your organization's policy before changing it. You can launch a one-time process with `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\PortGuard.ps1` if you trust the downloaded script and have reviewed its contents.

## What the scan means

A listening socket is not proof of a security vulnerability. A non-loopback address means the service may be reachable through a network interface, subject to Windows Firewall, router rules, network location, and other controls. PortGuard performs a local inventory; it does not probe remote hosts, test the internet path, identify software vulnerabilities, or verify that a firewall rule works from another device.

An inbound block rule restricts matching traffic but does not stop the service. An allow rule does not guarantee reachability if another firewall rule, router, or network policy blocks the traffic. Review the application and why the port is needed before changing access.

PortGuard only removes or replaces rules with its own `PortGuard-managed` names for the exact selected port and protocol. It does not reset Windows Firewall or modify other applications' rules.

## License

MIT. See [LICENSE](LICENSE).
