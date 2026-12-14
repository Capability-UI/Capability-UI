import { api, href, runAction, when } from './client.js';

const state = { meta: null, subjectId: '', tickets: [], comments: [], selected: null, canAssign: false, canEscalate: false };

function $(id) { return document.getElementById(id); }

async function load() {
  const [tickets, comments, view] = await Promise.all([
    api(`/api/read?subject=${encodeURIComponent(state.subjectId)}&resource=support.tickets`),
    api(`/api/read?subject=${encodeURIComponent(state.subjectId)}&resource=support.comments`),
    api(`/api/view?subject=${encodeURIComponent(state.subjectId)}`),
  ]);
  state.tickets = tickets.items;
  state.comments = comments.items;
  state.canAssign = view.capabilities.some((item) => item.id === 'tickets.assign');
  state.canEscalate = view.capabilities.some((item) => item.id === 'tickets.escalate');
  $('queue-meta').textContent = `${state.tickets.length} in queue`;
  if (!state.selected && state.tickets[0]) {
    open(state.tickets[0].id);
    return;
  }
  renderList();
  if (state.selected) open(state.selected.id);
}

const ALLOWED_PRIORITIES = new Set(['low', 'medium', 'high', 'urgent', 'normal']);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function renderList() {
  const list = $('list');
  list.replaceChildren();
  for (const ticket of state.tickets) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = `ticket${state.selected?.id === ticket.id ? ' on' : ''}`;
    const priClass = ALLOWED_PRIORITIES.has(ticket.priority) ? ticket.priority : 'normal';
    button.append(
      el('span', `pri ${priClass}`, `${ticket.priority} · ${ticket.slaMinutes}m`),
      el('strong', '', ticket.title),
      el('span', '', `${ticket.customer} · ${ticket.status}`),
    );
    button.addEventListener('click', () => open(ticket.id));
    list.append(button);
  }
}

function open(id) {
  state.selected = state.tickets.find((item) => item.id === id) ?? null;
  renderList();
  const ticket = state.selected;
  const detail = $('detail');
  detail.replaceChildren();
  if (!ticket) {
    const emptyBody = el('div', 'detail-body');
    emptyBody.append(el('p', 'empty', 'Pick a ticket from the queue to open the thread.'));
    detail.append(emptyBody);
    return;
  }
  const thread = state.comments.filter((item) => item.ticketId === ticket.id);
  const bodyWrap = el('div', 'detail-body');
  bodyWrap.append(
    el('p', 'quiet', ticket.id),
    el('h2', '', ticket.title),
  );
  const pills = el('div', 'pills');
  pills.append(
    el('span', 'pill', ticket.customer),
    el('span', 'pill', ticket.status),
    el('span', 'pill', String(ticket.assignee ?? '').replace('user:', '')),
    el('span', 'pill', ticket.requester),
  );
  bodyWrap.append(pills);
  if (ticket.internalNotes) {
    const internal = el('div', 'internal');
    internal.append(el('strong', '', 'Internal'), el('p', '', ticket.internalNotes));
    bodyWrap.append(internal);
  } else {
    bodyWrap.append(el('p', 'quiet', 'Internal notes are not available on this account.'));
  }
  bodyWrap.append(el('h3', '', 'Conversation'));
  const threadEl = el('div', 'thread');
  if (thread.length) {
    for (const item of thread) {
      const comment = el('div', 'comment');
      comment.append(
        el('strong', '', item.author),
        el('p', '', item.body),
        el('span', 'quiet', when(item.createdAt)),
      );
      threadEl.append(comment);
    }
  } else {
    threadEl.append(el('p', 'quiet', 'No public comments yet.'));
  }
  bodyWrap.append(threadEl);

  const lead = el('div', 'actions-row');
  lead.id = 'lead-actions';
  const flash = el('p', 'flash');
  flash.id = 'flash';
  flash.hidden = true;
  const warn = el('p', 'warn');
  warn.id = 'warn';
  warn.hidden = true;
  bodyWrap.append(lead, flash, warn);

  const commentForm = el('form', 'composer stack');
  commentForm.id = 'comment-form';
  const commentArea = document.createElement('textarea');
  commentArea.name = 'body';
  commentArea.rows = 3;
  commentArea.required = true;
  commentArea.placeholder = 'Reply to the requester';
  const commentBtn = el('button', 'primary', 'Add comment');
  commentBtn.type = 'submit';
  commentForm.append(commentArea, commentBtn);
  commentForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const body = new FormData(event.currentTarget).get('body');
    await runAction({ subjectId: state.subjectId, capability: 'tickets.comment', input: { ticketId: ticket.id, body } });
    await load();
  });

  detail.append(bodyWrap, commentForm);

  if (state.canAssign) {
    const assignForm = el('form', 'stack');
    assignForm.id = 'assign-form';
    const label = el('label', '', 'Assign');
    const select = document.createElement('select');
    select.name = 'assignee';
    for (const [val, text] of [['user:aisha', 'Aisha Rahman'], ['user:rio', 'Rio Patel']]) {
      const opt = el('option', '', text);
      opt.value = val;
      select.append(opt);
    }
    label.append(select);
    const submitBtn = el('button', 'primary', 'Update owner');
    submitBtn.type = 'submit';
    assignForm.append(label, submitBtn);
    assignForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const assignee = new FormData(event.currentTarget).get('assignee');
      await runAction({ subjectId: state.subjectId, capability: 'tickets.assign', input: { ticketId: ticket.id, assignee } });
      await load();
    });
    lead.append(assignForm);
  }
  if (state.canEscalate) {
    const escForm = el('form', 'stack');
    escForm.id = 'esc-form';
    const reasonArea = document.createElement('textarea');
    reasonArea.name = 'reason';
    reasonArea.rows = 2;
    reasonArea.required = true;
    reasonArea.placeholder = 'Why page on-call?';
    const escBtn = el('button', 'danger', 'Escalate');
    escBtn.type = 'submit';
    escForm.append(reasonArea, escBtn);
    escForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const reason = new FormData(event.currentTarget).get('reason');
      const result = await runAction({ subjectId: state.subjectId, capability: 'tickets.escalate', input: { ticketId: ticket.id, reason } });
      const target = document.getElementById(result.receipt.status === 'succeeded' ? 'flash' : 'warn');
      target.hidden = false;
      target.textContent = result.receipt.status === 'succeeded' ? 'On-call paged.' : 'You cannot escalate with this account.';
      await load();
    });
    lead.append(escForm);
  }
}

async function boot() {
  state.meta = await api('/api/meta');
  document.title = state.meta.product;
  state.subjectId = state.meta.defaultSubjectId;
  const select = $('principal');
  for (const principal of state.meta.principals) {
    const option = document.createElement('option');
    option.value = principal.id;
    option.textContent = `${principal.label} · ${principal.role}`;
    select.append(option);
  }
  select.value = state.subjectId;
  select.addEventListener('change', async () => {
    state.subjectId = select.value;
    state.selected = null;
    await load();
    $('detail').innerHTML = '<div class="detail-body"><p class="empty">Pick a ticket from the queue to open the thread.</p></div>';
  });
  document.querySelector('.top a').setAttribute('href', href('/explorer.html'));
  await load();
}

boot().catch((error) => { $('queue-meta').textContent = error.message; });
