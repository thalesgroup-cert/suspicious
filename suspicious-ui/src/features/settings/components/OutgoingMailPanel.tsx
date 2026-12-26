import * as React from "react";
import { Alert, Button, CircularProgress, FormControlLabel, Stack, Switch, TextField, Typography } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import {
  fetchOutgoingMail, saveOutgoingMail, testOutgoingMail, type OutgoingMail, type OutgoingMailFields,
} from "@/features/settings/api";
import { InnerCard } from "@/features/settings/components/cards";
import { useReportUnsaved } from "@/features/settings/unsaved";

const QUERY_KEY = ["settings", "outgoing_mail"];
type Group = "content" | "templates" | "links" | "socials";

/** Field -> [label, help]. */
const FIELDS: Record<Group, Record<string, [string, string?]>> = {
  content: {
    team_name: ["Team name", "Shown in the mail header and footer."],
    footer: ["Footer"],
    global_domain: ["Company domain", "Senders on this domain count as your own staff."],
    website: ["Company website"],
  },
  templates: {
    acknowledgement: ["Submission received"],
    review: ["Submission reviewed", "Can use {case_id} and {result}."],
    final: ["Analysis finished", "Can use {case_id}."],
    reassessed: ["Analyzed again", "Can use {case_id} and {result}."],
  },
  links: {
    submissions: ["Submissions page", "Where a mail's button leads."],
    glossary: ["Glossary"],
    security_contact: ["Security contact", "A web address or mailto: address."],
    security_text: ["Security contact text"],
    inquiry: ["Questions contact", "A web address or mailto: address."],
    inquiry_text: ["Questions contact text"],
  },
  socials: {
    facebook: ["Facebook"], twitter: ["Twitter"], instagram: ["Instagram"], linkedin: ["LinkedIn"], youtube: ["YouTube"],
  },
};
const TITLES: Record<Group, string> = {
  content: "Sender and texts", templates: "Subject lines", links: "Links", socials: "Social pages",
};

const reason = (error: unknown) => (error as { response?: { data?: { error?: string } } } | null)?.response?.data?.error;

type Form = Omit<OutgoingMail, "smtp"> & { smtp: { server: string; port: string; tls: boolean; username: string; password: string } };

function toForm({ smtp, ...rest }: OutgoingMail): Form {
  return { ...rest, smtp: { server: smtp.server, port: String(smtp.port), tls: smtp.tls, username: smtp.username, password: "" } };
}

function toFields({ smtp: { password, port, ...smtp }, ...rest }: Form): OutgoingMailFields {
  const number = Number(port);
  return { ...rest, smtp: { ...smtp, port: port.trim() && !Number.isNaN(number) ? number : port, ...(password && { password }) } };
}

function Card({ title, children }: React.PropsWithChildren<{ title: string }>) {
  return (
    <InnerCard sx={{ p: 2 }}>
      <Stack spacing={2}>
        <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 800 }}>{title}</Typography>
        {children}
      </Stack>
    </InnerCard>
  );
}

function MailForm({ saved }: { saved: OutgoingMail }) {
  const qc = useQueryClient();
  const initial = React.useMemo(() => toForm(saved), [saved]);
  const [edited, setEdited] = React.useState<Form | null>(null); // null: nothing edited
  const form = edited ?? initial;
  const dirty = JSON.stringify(form) !== JSON.stringify(initial);
  useReportUnsaved("outgoing_mail", dirty);

  const test = useMutation({ mutationFn: () => testOutgoingMail(toFields(form)) });
  const save = useMutation({
    mutationFn: () => saveOutgoingMail(toFields(form)),
    onSuccess: (next) => {
      qc.setQueryData(QUERY_KEY, next);
      setEdited(null);
    },
  });
  const change = (next: Form) => {
    setEdited(next);
    test.reset();
    save.reset();
  };
  const smtp = <K extends keyof Form["smtp"]>(key: K, value: Form["smtp"][K]) =>
    change({ ...form, smtp: { ...form.smtp, [key]: value } });

  const moved = (["server", "port", "tls", "username"] as const).some((k) => form.smtp[k] !== initial.smtp[k]);
  const passwordHelp = moved && form.smtp.username && !form.smtp.password
    ? "Enter the password again to use another server or login."
    : saved.smtp.has_password ? "Leave empty to keep the saved one." : undefined;
  const failed = save.error ?? test.error;
  const busy = save.isPending || test.isPending;

  const text = (label: string, value: string, onChange: (v: string) => void, extra: Partial<React.ComponentProps<typeof TextField>> = {}) => (
    <TextField size="small" fullWidth label={label} value={value} onChange={(e) => onChange(e.target.value)} {...extra} />
  );
  const group = (name: Group) => Object.entries(FIELDS[name]).map(([field, [label, help]]) => (
    <React.Fragment key={field}>
      {text(label, form[name][field] ?? "", (v) => change({ ...form, [name]: { ...form[name], [field]: v } }),
        { helperText: help })}
    </React.Fragment>
  ));

  return (
    <Stack spacing={2}>
      <Card title="Mail server">
        {text("Server", form.smtp.server, (v) => smtp("server", v), { helperText: "Leave empty to send no mail." })}
        {text("Port", form.smtp.port, (v) => smtp("port", v))}
        <FormControlLabel
          control={<Switch checked={form.smtp.tls} onChange={(e) => smtp("tls", e.target.checked)} />}
          label="STARTTLS"
        />
        {!form.smtp.tls && form.smtp.username && (
          <Alert severity="warning">Without STARTTLS the password is sent in clear.</Alert>
        )}
        {text("Login", form.smtp.username, (v) => smtp("username", v),
          { autoComplete: "off", helperText: "Empty for a relay that asks for none." })}
        {text("Password", form.smtp.password, (v) => smtp("password", v),
          { type: "password", autoComplete: "new-password", helperText: passwordHelp })}
      </Card>
      {(Object.keys(FIELDS) as Group[]).map((name) => (
        <Card key={name} title={TITLES[name]}>
          {name === "content" && text("Sender address", form.sender, (v) => change({ ...form, sender: v }),
            { helperText: "Case mails are sent from it. The feeder's reply is sent from the login, when there is one." })}
          {group(name)}
        </Card>
      ))}
      {test.data && (
        <Alert severity={test.data.ok ? "success" : "error"}>
          {test.data.ok ? `Sent to ${test.data.recipient}.` : test.data.error}
        </Alert>
      )}
      {failed && <Alert severity="error">{reason(failed) ?? "The request failed. Try again."}</Alert>}
      {save.isSuccess && <Alert severity="success">Saved.</Alert>}
      <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: "wrap" }}>
        <Button variant="contained" disabled={!dirty || busy} onClick={() => { test.reset(); save.mutate(); }}>Save</Button>
        <Button variant="outlined" disabled={!form.smtp.server.trim() || busy} onClick={() => { save.reset(); test.mutate(); }}>
          Send a test mail to me
        </Button>
      </Stack>
    </Stack>
  );
}

export function OutgoingMailPanel() {
  const query = useQuery({ queryKey: QUERY_KEY, queryFn: fetchOutgoingMail, retry: false });

  if (query.isPending) return <CircularProgress aria-label="Loading outgoing mail settings" />;
  if (!query.data) {
    return <Alert severity="error">{reason(query.error) ?? "Could not load the outgoing mail settings."}</Alert>;
  }
  return <MailForm saved={query.data} />;
}
