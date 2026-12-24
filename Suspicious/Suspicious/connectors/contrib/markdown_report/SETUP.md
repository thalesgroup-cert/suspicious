## What it needs

Object storage, which the stack already has (RustFS or GCS). It saves a Markdown report of each finished case.

## Get it

Nothing to install. It is part of the Suspicious image.

## Settings

- reports_bucket and key_prefix: where reports are stored. The defaults work.
- default_template_path: your own Jinja2 template, under `/app/custom_templates/`. The compose file mounts nothing there, so add a volume for it. Empty uses the built-in one.
- include_internal_comments: turn off if reports are shared outside the analysts.
- default_tlp and default_pap: markings written in the report.
- ui_base_url: the address of this Suspicious, for a link to the case.

## Check it

Enable it, finalise a test case and download its report. A missing report usually means the storage bucket cannot be written.
