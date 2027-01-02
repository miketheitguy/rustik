# Update illustrations

[Documentation](../README.md) / [Development](README.md)

Keep the explanation in the page usable without motion. Check labels at phone width and include text alternatives for diagrams.

## Choose the source format

- Edit [the message animation](../security/media/message.svg) as SVG. Keep the complete flow visible when motion is disabled.
- Edit Mermaid blocks in the Markdown source. Check both the success and failure paths against the referenced implementation.
- Open the original `.drawio.png` file in draw.io. Export as PNG with the diagram data embedded. A screenshot loses the editable shapes.
- To update the MSIX walkthrough, edit [the scene list and renderer](../../tools/security_walkthrough.py). Run `python tools/security_walkthrough.py` on Windows with Pillow and Segoe UI. The script rebuilds the full GIF, five clips and two still images, then checks frame counts and timing.
- Update the [incident index](../security/windows-cases.md#incident-index) when changing scene order. Open the rendered output at phone width and check that decision labels remain readable without color. Run `python tests/documentation.py` before committing.
