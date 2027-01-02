# Update illustrations

[Documentation](../README.md) / [Development](README.md)

Keep the explanation in the page usable without motion. Check labels at phone width and include text alternatives for diagrams.

## Match the security slides

Use the [MSIX walkthrough](../security/media/msix-isolation.gif) as the visual reference. Keep the source colors from [the renderer](../../tools/security_walkthrough.py). Use Segoe UI, a mint section label, a white title and gold column labels.

| Element | Color |
| --- | --- |
| Background and panels | `#0c192b` and `#192d47` |
| Primary and secondary text | `#f5f8ff` and `#bbcee4` |
| Requests and checks | `#79caff` and `#c9aeff` |
| Success, caution and denial | `#62edbb`, `#ffd079` and `#ff918a` |

## Choose the source format

- Edit [the message animation](../security/media/message.svg) as SVG. Keep the complete flow visible when motion is disabled.
- Open the original `.drawio.png` file in draw.io. Keep the 1080-unit canvas width and export at 150% with the diagram data embedded. Reopen the PNG to verify that the shapes remain editable.
- To update the MSIX walkthrough, edit [the scene list and renderer](../../tools/security_walkthrough.py). Run `python tools/security_walkthrough.py` on Windows with Pillow and Segoe UI. The script rebuilds the full GIF, five clips and two still images, then checks frame counts and timing.
- Update the [incident index](../security/windows-cases.md#incident-index) when changing scene order. Open the rendered output at phone width and check that decision labels remain readable without color. Run `python tests/documentation.py` before committing.
