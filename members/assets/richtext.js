// Formatted announcement text: an allow-list HTML cleaner shared by the admin editor and the member
// site (members/assets/richtext.js must stay an identical copy; a unit test checks this).
// Only simple formatting survives: no scripts, event handlers, iframes, images, forms or CSS tricks.

export const FONT_FAMILIES = {
  Inter: "'Inter', system-ui, sans-serif",
  Arial: 'Arial, Helvetica, sans-serif',
  Georgia: 'Georgia, serif',
  'Times New Roman': "'Times New Roman', Times, serif",
  Verdana: 'Verdana, Geneva, sans-serif',
  'Trebuchet MS': "'Trebuchet MS', sans-serif",
  'Courier New': "'Courier New', monospace"
};

// execCommand('fontSize', n) produces these keywords; the legacy <font size> values map onto them.
export const FONT_SIZES = ['x-small', 'small', 'medium', 'large', 'x-large', 'xx-large', 'xxx-large'];
export const MAX_RICH_LENGTH = 20000;

const TAGS = {
  B: 'strong', STRONG: 'strong', I: 'em', EM: 'em', U: 'u', S: 's', STRIKE: 's', DEL: 's',
  P: 'p', DIV: 'p', BR: 'br', SPAN: 'span', FONT: 'span', UL: 'ul', OL: 'ol', LI: 'li',
  H1: 'h2', H2: 'h2', H3: 'h3', H4: 'h4', BLOCKQUOTE: 'blockquote', A: 'a', SUB: 'sub', SUP: 'sup', HR: 'hr', MARK: 'mark'
};
// Dropped together with everything inside them.
const DROP = new Set(['SCRIPT', 'STYLE', 'TEMPLATE', 'IFRAME', 'OBJECT', 'EMBED', 'SVG', 'MATH', 'NOSCRIPT', 'TITLE',
  'HEAD', 'META', 'LINK', 'FORM', 'INPUT', 'BUTTON', 'SELECT', 'TEXTAREA', 'VIDEO', 'AUDIO', 'IMG', 'PICTURE', 'CANVAS', 'FRAME', 'FRAMESET']);
const BLOCKS = new Set(['p', 'ul', 'ol', 'li', 'h2', 'h3', 'h4', 'blockquote']);

const COLOR = /^(#[0-9a-f]{3,8}|rgba?\(\s*\d{1,3}%?\s*,\s*\d{1,3}%?\s*,\s*\d{1,3}%?\s*(,\s*(0|1|0?\.\d+)\s*)?\)|[a-z]{3,20})$/i;

function cleanStyle(prop, value) {
  const v = String(value || '').trim().toLowerCase();
  if (!v || v.length > 80 || /url|expression|javascript|[\\;{}<>]/.test(v)) return '';
  switch (prop) {
    case 'color':
    case 'background-color':
      return COLOR.test(v) && v !== 'transparent' && v !== 'inherit' && v !== 'initial' ? v : '';
    case 'font-size': {
      if (FONT_SIZES.includes(v)) return v;
      const m = v.match(/^(\d{1,3}(?:\.\d+)?)(px|pt|em|rem|%)$/);
      if (!m) return '';
      const px = Number(m[1]) * ({ px: 1, pt: 1.33, em: 16, rem: 16, '%': 0.16 }[m[2]]);
      return px >= 9 && px <= 48 ? v : '';
    }
    case 'font-family': {
      const first = v.split(',')[0].replace(/["']/g, '').trim();
      const name = Object.keys(FONT_FAMILIES).find(n => n.toLowerCase() === first);
      return name ? FONT_FAMILIES[name] : '';
    }
    case 'font-weight':
      return /^(bold|bolder|normal|[1-9]00)$/.test(v) ? v : '';
    case 'font-style':
      return v === 'italic' || v === 'normal' ? v : '';
    case 'text-decoration':
    case 'text-decoration-line':
      return /^(underline|line-through|none)( (underline|line-through))?$/.test(v) ? v : '';
    case 'text-align':
      return ['left', 'right', 'center', 'justify'].includes(v) ? v : '';
    default:
      return '';
  }
}

const STYLE_PROPS = ['color', 'background-color', 'font-size', 'font-family', 'font-weight', 'font-style', 'text-decoration-line', 'text-decoration', 'text-align'];

function safeHref(href) {
  const h = String(href || '').trim();
  if (/^https?:\/\/[^\s"'<>]+$/i.test(h) || /^mailto:[^\s"'<>]+$/i.test(h) || /^tel:\+?[\d\s-]{3,20}$/i.test(h)) return h.slice(0, 500);
  return '';
}

function copyChildren(from, to, out) {
  for (const child of Array.from(from.childNodes)) cleanNode(child, to, out);
}

function cleanNode(node, parent, out) {
  if (node.nodeType === 3) { // text
    parent.appendChild(out.createTextNode(node.nodeValue));
    return;
  }
  if (node.nodeType !== 1) return; // comments etc.
  const tag = node.tagName.toUpperCase();
  if (DROP.has(tag)) return;
  const mapped = TAGS[tag];
  if (!mapped) { copyChildren(node, parent, out); return; } // unknown wrapper: keep its text
  const el = out.createElement(mapped);
  if (mapped !== 'br' && mapped !== 'hr') {
    const styles = [];
    const style = node.style;
    if (style) {
      for (const prop of STYLE_PROPS) {
        const v = cleanStyle(prop, style.getPropertyValue(prop));
        if (v && !styles.some(s => s.startsWith(`${prop === 'text-decoration' ? 'text-decoration-line' : prop}:`))) {
          styles.push(`${prop === 'text-decoration' ? 'text-decoration-line' : prop}: ${v}`);
        }
      }
    }
    if (tag === 'FONT') {
      const face = cleanStyle('font-family', node.getAttribute('face'));
      if (face) styles.push(`font-family: ${face}`);
      const size = Number(node.getAttribute('size'));
      if (size >= 1 && size <= 7) styles.push(`font-size: ${FONT_SIZES[size - 1]}`);
      const color = cleanStyle('color', node.getAttribute('color'));
      if (color) styles.push(`color: ${color}`);
    }
    const align = cleanStyle('text-align', node.getAttribute('align'));
    if (align && BLOCKS.has(mapped)) styles.push(`text-align: ${align}`);
    if (styles.length) el.setAttribute('style', styles.join('; '));
    if (mapped === 'a') {
      const href = safeHref(node.getAttribute('href'));
      if (!href) { copyChildren(node, parent, out); return; }
      el.setAttribute('href', href);
      el.setAttribute('target', '_blank');
      el.setAttribute('rel', 'noopener noreferrer nofollow');
    }
    copyChildren(node, el, out);
    // Drop empty inline wrappers left behind by the editor.
    if (!el.childNodes.length && !BLOCKS.has(mapped)) return;
  }
  parent.appendChild(el);
}

/** Returns cleaned HTML that is safe to put into innerHTML. Requires a browser (DOMParser). */
export function sanitizeRichText(html) {
  const input = String(html || '').slice(0, MAX_RICH_LENGTH * 2);
  const src = new DOMParser().parseFromString(`<!doctype html><body>${input}`, 'text/html');
  const out = document.implementation.createHTMLDocument('');
  const root = out.createElement('div');
  copyChildren(src.body, root, out);
  let result = root.innerHTML.replace(/(<p><br><\/p>\s*)+$/g, '').trim();
  if (result.length > MAX_RICH_LENGTH) result = result.slice(0, MAX_RICH_LENGTH).replace(/<[^>]*$/, '');
  return result;
}

/** Plain text of formatted HTML (for excerpts, search and SMS). */
export function richTextToPlain(html) {
  const docu = new DOMParser().parseFromString(`<!doctype html><body>${String(html || '').replace(/<\/(p|li|h[1-6]|blockquote|div)>/gi, '$&\n').replace(/<br\s*\/?>/gi, '\n')}`, 'text/html');
  return (docu.body.textContent || '').replace(/\n{3,}/g, '\n\n').trim();
}
