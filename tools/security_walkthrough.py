"""Render the Windows MSIX walkthrough with Pillow and the Windows UI fonts."""
import os
from functools import cache
from pathlib import Path
from typing import NamedTuple

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parents[1] / "docs/security/media"
FONTS = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts"
NAVY, PANEL, INK, MUTED = "#0c192b", "#192d47", "#f5f8ff", "#bbcee4"
BLUE, GREEN, RED, GOLD, PURPLE = "#79caff", "#62edbb", "#ff918a", "#ffd079", "#c9aeff"


class KeySlide(NamedTuple):
    title: str
    provider: str
    usage: str
    steps: tuple[str, str, str]
    protection: str
    limit: str
    headers: tuple[str, str, str] = ("REQUEST", "PROVIDER", "RESULT")


class FileSlide(NamedTuple):
    title: str
    incident: str
    attack: str
    resource: str
    app_rights: str
    result: str
    explanation: str


# Fictional token identities shared with the Windows guide.
USER_SID = "S-1-5-21-111-222-333-1001"
PACKAGE_SID = "S-1-15-2-101-202-303-404-505-606-707"

# Numbering also indexes the incident sources in docs/security/windows-cases.md.
# Pairs introduce chapters. The three-field row draws the nested isolation diagram.
SCENES = [
    ("AppContainer isolation", "Which files and processes can Rustik reach?"),
    ("Write isolation", "WannaCry", "File tampering"),
    FileSlide("AppContainer SID overlap", "WannaCry", "File tampering", "budget.xlsx",
              "Read only", "Read allowed   /   Write denied",
              "Only read access appears on both sides."),
    FileSlide("File read permissions", "RedLine Stealer", "Session cookie theft",
              "Browser cookies", "No grant", "Read denied",
              "No package, capability or app group grants access here."),
    ("Process access rights", "QakBot", "Process injection",
     "Write to Explorer", "No write handle", "Write denied"),
    ("Registry virtualization", "Putter Panda", "Persistence at sign-in",
     "Set a Run value", "Private copy", "Host unchanged"),
    ("Keys and networking", "Who can use a signing key or reach a local service?"),
    ("Non-exportable keys", "Stuxnet", "Theft of signing keys",
     "Export key", "Provider policy", "Export denied"),
    KeySlide("Windows Hello at rest", "Microsoft Passport Key Storage Provider",
             "/cert create hello", ("Copied files", "No original TPM", "Cannot sign"),
             "TPM-backed Hello uses the device plus a PIN or biometric.",
             "A disk copy alone fails here. Policy can also allow software keys.",
             ("DISK THEFT", "DEVICE CHECK", "RESULT")),
    KeySlide("TPM device binding", "Microsoft Platform Crypto Provider",
             "/cert create tpm", ("Ask to sign", "Original TPM", "Signature only"),
             "The Trusted Platform Module signs without releasing the key.",
             "Rustik does not require a Hello prompt for this TPM key."),
    KeySlide("Software key export policy", "Microsoft Software Key Storage Provider",
             "/cert create software", ("Export key", "Export policy", "Export denied"),
             "By default, Windows allows signing and blocks key export.",
             "VBS is optional here. Adding exportable allows encrypted backup."),
    KeySlide("Virtualization-based security (VBS)", "Microsoft Software Key Storage Provider",
             "/cert create vbs", ("Ask to sign", "Sign with key", "Signature only"),
             "The hypervisor shields VTL1 key memory from the VTL0 kernel.",
             "Authorized signing still works. Setup fails without verified isolation.",
             ("VTL0  /  WINDOWS", "VTL1  /  SECURE", "VTL0  /  RUSTIK")),
    KeySlide("Smart card key protection", "Microsoft Smart Card Key Storage Provider",
             "Existing certificate", ("Sign in", "Card removed", "Cannot sign"),
             "A key generated on the card stays there during signing.",
             "Windows can cache the PIN. A fresh prompt is not guaranteed."),
    ("Loopback isolation", "Logitech Options", "Abuse of a local service",
     "Dial 127.0.0.1", "No exemption", "Dial blocked"),
    ("Process protections", "What can load or run inside the client?"),
    ("Image load policy", "CVE-2011-1980", "DLL planting",
     "DLL on a share", "No remote DLLs", "Load denied"),
    ("Legacy extension points", "WebHancer", "Winsock interception",
     "Load old LSP", "LSP disabled", "Load blocked"),
    ("Arbitrary Code Guard", "CVE-2010-3962", "Execution of heap data",
     "Allow execution", "ACG enabled", "Change denied"),
    ("Compiler and linker", "Which checks travel with the executable?"),
    ("Integer overflow checks", "CVE-2013-7353", "Length wraparound",
     "255 + 1 as u8", "Overflow check", "Abort before 0"),
    ("Stack protection", "SQL Slammer", "Stack buffer overwrite",
     "Canary changed", "Check at exit", "Abort return"),
    ("Control Flow Guard", "CVE-2012-4969", "Corrupted function pointer",
     "Indirect call", "Invalid target", "Call blocked"),
    ("Address randomization", "CVE-2013-3893", "Fixed-address code reuse",
     "Guess address", "DLL relocated", "Guess misses"),
    ("Return protection", "CVE-2014-1761", "Return-oriented programming",
     "Changed return", "Shadow stack", "Mismatch traps"),
    ("Zero initialization", "Win32k disclosure", "Stale stack data",
     "Local buffer", "Initialize to 0", "No stale bytes"),
    ("Speculation barriers", "Spectre v1", "Speculative out-of-bounds read",
     "Index 12 of 8", "LFENCE", "No early read"),
    ("Straight-line speculation", "CVE-2020-13844", "Speculation after a return",
     "ARM64 return", "DSB SY + ISB", "Stop fallthrough"),
    ("Combined protections", "What happens if one check misses a bug?"),
    FileSlide("Independent access checks", "RedLine Stealer", "Compromised client",
              "Browser cookies", "No grant", "Read denied",
              "Code running inside Rustik still has the same package SID."),
]
NOTES = {
    5: "Changing another process requires rights to its memory.",
    6: "In this virtualized key, only Rustik sees the new value.",
    8: "The provider can sign without handing over the private key.",
    14: "The default MSIX rules restrict local TCP connections.",
    16: "Windows rejects the remote image before its code runs.",
    17: "Windows skips legacy Winsock layered service providers.",
    18: "DEP blocks execution. ACG blocks the permission change.",
    20: "Rust release builds enable overflow-checks for arithmetic.",
    21: "Rust uses -Z stack-protector=all. Native x64 C uses /GS.",
    22: "The compiler guards the call. Windows checks its destination.",
    23: "/DYNAMICBASE and /HIGHENTROPYVA vary image placement.",
    24: "Enforced x64 CET compares returns. ARM64 uses signed returns.",
    25: "ARM64 native C uses -ftrivial-auto-var-init=zero.",
    26: "x64 /Qspectre adds fences at selected native bounds checks.",
    27: "ARM64 native C uses -mharden-sls=retbr.",
}


@cache
def font(size, bold):
    return ImageFont.truetype(str(FONTS / ("segoeuib.ttf" if bold else "segoeui.ttf")), size)


def frame(number, phase, travel=0):
    scene = SCENES[number - 1]
    image = Image.new("RGB", (1080, 620), NAVY)
    draw = ImageDraw.Draw(image)

    def label(x, y, value, size, color=INK, width=980, bold=True, center=False):
        while draw.textlength(value, font=font(size, bold)) > width:
            size -= 1
        if size < 22:
            raise ValueError(value)
        draw.text((x, y), value, font=font(size, bold), fill=color,
                  anchor="mm" if center else "lm")

    def box(x, y, w, h, color):
        draw.rounded_rectangle((x, y, x+w, y+h), radius=15, fill=PANEL, outline=color, width=3)

    def arrow(x, y, length, color):
        end = x + length
        draw.line((x, y, end, y), fill=color, width=5)
        draw.polygon([(end, y-10), (end+14, y), (end, y+10)], color)

    label(46, 47, "RUSTIK    /    WINDOWS MSIX", 25, GREEN)
    label(917, 47, f"{number:02}  /  {len(SCENES)}", 26, MUTED)
    draw.line((46, 85, 1034, 85), fill=PANEL, width=5)
    draw.line((46, 85, 46+988*number//len(SCENES), 85), fill=GREEN, width=5)
    if len(scene) == 2:
        chapter = sum(len(s) == 2 for s in SCENES[:number])
        label(50, 210, f"CHAPTER   0{chapter}", 28, GOLD)
        label(46, 301, scene[0], 68)
        label(50, 394, scene[1], 36, MUTED, bold=False)
        for i in range(5):
            draw.rounded_rectangle((50+i*198, 513, 226+i*198, 525), 6,
                                   GREEN if i < chapter else PANEL)
        return image
    label(46, 144, scene[0], 51)
    key = isinstance(scene, KeySlide)
    if key:
        label(48, 208, scene.provider + "    /    " + scene.usage, 29, GOLD)
    else:
        label(48, 208, scene[2] + "    /    " + scene[1], 30, GOLD)
    if isinstance(scene, FileSlide):
        label(48, 261, scene.resource, 32)
        label(716, 261, "EXAMPLE PERMISSIONS", 23, MUTED, 315)
        for i, (name, sid, rights, color) in enumerate([
            ("User SID", USER_SID, "Read + write", BLUE),
            ("App SID", PACKAGE_SID, scene.app_rights, PURPLE),
        ]):
            if phase >= i:
                y = 290 + 88*i
                box(46, y, 988, 77, color)
                label(66, y+38, name, 29, color)
                label(221, y+38, sid, 28, INK, 545, bold=False)
                label(802, y+38, rights, 30, INK, 217)
        if phase >= 2:
            label(48, 502, "Result", 28, MUTED)
            label(222, 502, scene.result, 35, GOLD if scene.app_rights == "Read only" else RED)
            label(48, 570, scene.explanation, 31, INK, bold=False)
    elif len(scene) == 3:
        for i, (title, data, control, color) in enumerate([
            ("Kernel and system", "Driver memory", "User mode blocks direct writes", PURPLE),
            ("Medium integrity", "Notepad draft · budget.xlsx", "Process rights and file ACLs", BLUE),
            ("Rustik AppContainer", "Low integrity · LocalState", "Read only on budget.xlsx", GREEN),
        ]):
            x, y = 46 + 36*i, 256 + 87*i
            box(x, y, 484-47*i, 266-96*i, color)
            label(x+18, y+24, title, 26, color)
            label(x+18, y+56, data, 23, INK, bold=False)
            if phase >= 2-i:
                label(563, y+37, control, 27, color, 469)
        if phase == 2:
            label(48, 573, "Denied   /   Rustik cannot overwrite budget.xlsx here.", 31, RED)
    else:
        headers = scene.headers if key else ("REQUEST", "CHECK", "RESULT")
        success = (scene.steps[-1] == "Signature only" if key else
                   scene[0] in ("Registry virtualization", "Zero initialization"))
        for i, value in enumerate(scene.steps if key else scene[3:]):
            color = [BLUE, PURPLE, GREEN if success else RED][i]
            x = 46 + 350*i
            box(x, 278, 288, 144, color if phase >= i else PANEL)
            if phase >= i:
                label(x+144, 315, headers[i], 22, color, center=True)
                label(x+144, 370, value, 32, INK, 266, center=True)
                if i:
                    arrow(x-53, 349, 30, color)
        if travel:
            x = 340 + 350 * phase + travel * 10
            draw.ellipse((x-6, 343, x+6, 355), GREEN)
        if phase == 2:
            if key:
                label(46, 487, scene.protection, 31, INK)
                label(46, 555, scene.limit, 29, MUTED, bold=False)
                return image
            label(46, 496, NOTES[number], 32, INK, bold=False)
            reference = {
                5: "Process handle   /   PROCESS_VM_WRITE + PROCESS_VM_OPERATION",
                6: "Registry   /   Example of a virtualized key",
                8: "Windows certificate provider   /   Non-exportable key policy",
                14: "Network isolation   /   Default MSIX launch",
                16: "ProcessImageLoadPolicy   /   NoRemoteImages",
                17: "ProcessExtensionPointDisablePolicy",
                18: "ProcessDynamicCodePolicy   /   ProhibitDynamicCode",
                20: "Cargo.toml   /   profile.release",
                21: "Rust   /   Stack canary check before return",
                22: "rustc   /   -C control-flow-guard=yes     +     /GUARD:CF",
                23: "PE loader   /   High-entropy address space layout randomization",
                24: "x64   /   CET shadow stack enabled",
                25: "ARM64   /   AWS-LC native C",
                26: "x64   /   AWS-LC native C",
                27: "ARM64   /   AWS-LC native C",
            }
            label(46, 569, reference[number], 24, MUTED)
    return image


def render():
    frames, durations = [], []
    for i, scene in enumerate(SCENES, 1):
        hold = 7150 if isinstance(scene, KeySlide) else 5150
        delays = [3300] if len(scene) == 2 else [950, 1100, hold]
        if isinstance(scene, FileSlide):
            delays = [1300, 1500, 6400]
        for phase, delay in enumerate(delays):
            image = frame(i, phase)
            if i == 2 and phase == 2:
                image.save(OUT / "msix-write-isolation.png")
            if i == 3 and phase == 2:
                image.save(OUT / "msix-sid-overlap.png")
            frames.append((i, image.quantize(128)))
            moving = len(scene) > 3 and not isinstance(scene, FileSlide) and phase < 2
            durations.append(delay - 240 if moving else delay)
            if moving:
                for step in range(1, 5):
                    frames.append((i, frame(i, phase, step).quantize(128)))
                    durations.append(60)
    for name, start, end in [
        ("msix-isolation", 1, len(SCENES)), ("msix-appcontainer", 1, 14),
        ("msix-key-providers", 8, 13), ("windows-reads-and-writes", 1, 6),
        ("windows-protections", 15, 18),
        ("msix-compiler-options", 19, 27),
    ]:
        selected = [(im, ms) for (n, im), ms in zip(frames, durations) if start <= n <= end]
        images, times = zip(*selected)
        path = OUT / (name + ".gif")
        images[0].save(path, save_all=True, append_images=images[1:], duration=times,
                       optimize=False, disposal=1)
        with Image.open(path) as gif:
            assert gif.n_frames == len(images) and "loop" not in gif.info
            for index in range(gif.n_frames):
                gif.seek(index)
                gif.load()
                assert gif.info["duration"] == times[index]
        print(name, len(images), sum(times)/1000)


if __name__ == "__main__":
    render()
