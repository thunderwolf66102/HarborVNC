# HarborVNC

A portable Windows viewer for direct VNC connections to a Mac, a Linux desktop or an UltraVNC server. No account with a viewer vendor, cloud service, trial, installer or .NET runtime is required.

## Connect to a Mac

On the Mac, open **System Settings → General → Sharing**. If **Remote Management** is enabled, keep it on. Click its **ⓘ** button and check **Allow access for**. On [macOS 27 Golden Gate](https://support.apple.com/guide/mac-help/mh11851/27/mac/27), selecting who can connect and granting permissions are separate steps.

- **All users** — Click **Options**, enable **Observe** and **Control** for screen access, then click **OK**. The selected permissions apply to every eligible local account.
- **Only these users** — Add or select the intended account and grant **Observe** and **Control**. Preserve any other accounts that need access. Leave unrelated administrative permissions off.
- If neither sharing service is enabled, turn on **Screen Sharing** and allow the account you'll use. [macOS allows only one of these services at a time](https://support.apple.com/en-gb/guide/mac-help/mh11848/mac).

Save the settings with **Done**.

1. On Windows, extract the ZIP to a trusted folder and run **HarborVNC.exe**. Use the x64 build on 64-bit Windows or x86 on 32-bit Windows.
2. Enter the Mac's IP address or resolvable host name. Set **Port** to **5900** unless you've configured another port. Leave **Authentication** on **Auto** and select **Connect**.
3. For **Mac account**, enter the short name shown by `whoami` in Terminal while signed in as that user on the Mac, and the password used to unlock that account. If the Mac refuses the login, check [Remote Management access](https://support.apple.com/guide/mac-help/mh11851/mac) and [permissions for each user](https://support.apple.com/guide/remote-desktop/apd84ce53cb/mac) before retrying.

**Separate VNC password.** If you choose to enable this alternative on a trusted network, open the information panel for the active service. Under **Remote Management** (or **Computer Settings** on older versions), enable **VNC viewers may control screen with password** and set a unique eight-character ASCII password. Never reuse a Mac account password. On Windows select **Classic VNC password** explicitly, then connect with that separate password. Auto prefers Mac account login when both methods are available. See [Apple's VNC access guidance](https://support.apple.com/guide/remote-desktop/apde0dd523e/mac).

**Use a trusted network or a VPN.** Mac account authentication protects the login exchange, but the desktop and keyboard traffic remain unencrypted. Classic VNC also leaves session traffic unencrypted. Neither method verifies the server's identity. Do not expose port 5900 directly to the internet. For a remote network, connect to the VPN first and use the machine's private address.

## Recent connections

Open the dropdown in **Computer name or IP address** to see the eight most recent successful connections. Select a row to fill in the host and port, or type a new address. You can edit either field before connecting.

Reconnecting moves that host and port to the top. Different ports on the same host get separate entries. Failed and canceled attempts leave the list unchanged.

HarborVNC saves only the host and port in the current Windows user's registry under `HKEY_CURRENT_USER\Software\HarborVNC`, in the `RecentConnections` value. Usernames and passwords are never saved.

## Authentication

Auto reads the server's RFB security offers before asking for credentials. It prefers the first applicable method in this table. The login window shows the chosen method and any other recognized offers. To override the choice, cancel and select a specific method in the connection window.

| Selection | Server configuration | What to enter |
| --- | --- | --- |
| UltraVNC SecureVNC | Integrated SecureVNC type 0x73 with a matching local plugin | VNC password or plugin passphrase in printable ASCII |
| Linux / VeNCrypt | VeNCrypt 0.2 with X509Plain or X509Vnc | Linux account for X509Plain, VNC password for X509Vnc |
| Mac account | Apple Remote Desktop authentication, type 30 | Mac user name and password, up to 63 UTF-8 bytes each |
| Classic VNC password | VNC authentication, type 2 | A VNC password in printable ASCII |

For classic VNC, X509Vnc and UltraVNC in VNC password mode, HarborVNC uses the first eight printable ASCII characters of a longer password. Mac and Linux account passwords and SecureVNC passphrases keep their full length within their respective protocol limits.

If VeNCrypt lacks a supported certificate mode and the server also advertises classic VNC, Auto offers a fresh classic connection with a warning. It requires explicit confirmation. A rejected login or failed TLS handshake ends the attempt. The viewer never saves credentials or retries a password with a different method.

### Linux

The Linux machine must run a VNC server. For Linux account login, configure [TigerVNC Xvnc](https://tigervnc.org/doc/Xvnc.html) with **X509Plain**, its X.509 certificate and private key, and the appropriate **PlainUsers** and PAM settings. For a separate VNC password over TLS, use **X509Vnc**. A VNC server can share an existing desktop or start a virtual session depending on its configuration. Use its actual TCP port, commonly 5901 for display 1.

The viewer supports TLS 1.2 with ECDHE and AES-GCM. It checks certificate dates and asks you to verify the leaf certificate on each connection. It does not validate a CA chain or hostname. Compare the entire SHA-256 fingerprint using a trusted terminal on the server. Replace the sample file with the server's configured certificate.

```sh
openssl x509 -in server.crt -noout -fingerprint -sha256
```

Decline if you cannot verify it. Servers configured for VncAuth alone work with the classic mode. Anonymous TLS, unencrypted Plain, RDP and SSH are unsupported.

### UltraVNC

Enable SecureVNC on the server with VNC password or plugin passphrase authentication. Obtain the plugin from the [official UltraVNC distribution](https://uvnc.com/downloads/ultravnc.html). Put **SecureVNCPlugin64.dsm** for x64 or **SecureVNCPlugin.dsm** for x86 beside HarborVNC.exe. Match the viewer architecture. The DSM is native executable code. Keep both files in a trusted folder and do not use plugins from untrusted sources.

This mode encrypts the session using the plugin. HarborVNC does not independently verify the UltraVNC server identity. The plugin is loaded only for SecureVNC and is distributed separately. Legacy DSM framing, type 0x72, MS-Logon and client certificate setup are unsupported.

## Controls and limits

- Press **F11** to toggle full screen. Move the pointer to the **top center edge** to reveal the tray with **Minimize**, **Exit full screen** and **Disconnect**. Move away and the tray hides. It works in view-only mode and stays closed while dragging. Closing the desktop window also disconnects.
- Select **View only** to suppress keyboard and mouse events. **Use Ctrl as Mac Command** sends the Meta keysym for Ctrl. Enable it for Mac shortcuts.
- The viewer scales the image to fit and supports left, middle and right clicks, dragging, vertical scrolling, common keyboard shortcuts and function keys. Windows-reserved shortcuts stay local. Complex keyboard layouts, dead keys and IME input have limited support.
- Supported RFB versions are 3.3, 3.7 and 3.8, including Apple's 3.889 greeting. Encodings include Raw, CopyRect and Hextile with DesktopSize and LastRect. The limit is 32 megapixels and 16,384 pixels on either axis. Raw frames can be slow on low-bandwidth links.
- Clipboard synchronization, file transfer, unauthenticated sessions and proprietary cloud connections are disabled or unsupported.

## Build and verify

Use GNU Make on Linux with a C++17 host compiler, MinGW-w64 GCC/G++ with POSIX threads and windres for each Windows architecture, curl, sha256sum, tar with bzip2 and zip. The first build fetches [Mbed TLS 3.6.8](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-3.6.8), checks the release SHA-256 and compiles the required modules statically. For an offline build, put the official mbedtls-3.6.8.tar.bz2 in build/ first.

```sh
make -j4 test
make -j4 ARCH=x64 package
make -j4 ARCH=x86 package
```

The ZIPs are in dist/. Windows builds target the Windows 7 API and PE subsystem 6.01. These builds are unsigned. Test on your intended Windows version before relying on them. The initial x64 validation used Wine and local protocol fixtures. Native Windows 7, 32-bit execution and live Mac, Linux and UltraVNC desktops remain unverified.

For a manual loopback test, install Python 3 with the cryptography package and OpenSSL. Run `python3 tests/server.py` on the viewer machine. Connect to 127.0.0.1 port 5900 with Auto. Follow the terminal prompts, compare the test certificate fingerprint, and use only the printed dummy login. Each session ends after a click and an A keypress. The last case asks for consent to reconnect with classic VNC.

Run `python3 tests/server.py mac4096 tray` for two additional checks. The first uses a 4096-bit test group and expects the entire dummy Mac password `password-extra`. The second uses classic VNC and expects the same input truncated to `password`. Select **View only** before connecting for the second test, enter full screen, try some clicks and keystrokes, and disconnect using the tray. The test checks that no remote input was sent.

For an integrated plugin test, run `make ARCH=x64 dsm-test`. Place the official x64 DSM in build/x64/ and run plugin_test.exe there under Windows or Wine. It creates client and server plugin instances, checks the handshake and tests encrypted traffic in both directions. Use ARCH=x86 and the x86 plugin for the other build.

## Protocol and dependency references

The implementation follows [RFC 6143](https://www.rfc-editor.org/rfc/rfc6143), the [community RFB extensions](https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst), [LibVNC's Apple login exchange](https://github.com/LibVNC/libvncserver/blob/master/src/libvncclient/rfbclient.c), and [UltraVNC's integrated plugin ABI](https://github.com/ultravnc/UltraVNC/blob/main/DSMPlugin/DSMPlugin.h) and [viewer handshake](https://github.com/ultravnc/UltraVNC/blob/main/vncviewer/ClientConnection.cpp). Mbed TLS is used under Apache 2.0. Its upstream license text is included in each binary package.
