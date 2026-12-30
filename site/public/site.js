(() => {
  "use strict";

  const COPY_RESET_MS = 1800;
  const TOOLTIP_WIDTH_GUARD_PX = 320;

  let announcer = null;

  function ensureAnnouncer() {
    if (announcer) {
      return announcer;
    }
    const el = document.createElement("div");
    el.className = "sr-only";
    el.setAttribute("aria-live", "polite");
    el.setAttribute("aria-atomic", "true");
    document.body.appendChild(el);
    announcer = el;
    return el;
  }

  function announce(message) {
    const region = ensureAnnouncer();
    region.textContent = "";
    window.setTimeout(() => {
      region.textContent = message;
    }, 10);
  }

  function fallbackCopyText(text) {
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const area = document.createElement("textarea");
    area.value = text;
    area.className = "sr-only";
    area.setAttribute("readonly", "");
    document.body.appendChild(area);
    let ok = false;
    try {
      area.select();
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    } finally {
      area.remove();
      if (previousFocus && typeof previousFocus.focus === "function") {
        previousFocus.focus();
      }
    }
    return ok;
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      return navigator.clipboard.writeText(text).then(
        () => true,
        () => fallbackCopyText(text),
      );
    }
    return Promise.resolve(fallbackCopyText(text));
  }

  function wireCopyButton(btn, getText, defaultLabel) {
    let resetTimer = null;
    const defaultAriaLabel = btn.getAttribute("aria-label");
    const reset = () => {
      if (resetTimer !== null) {
        window.clearTimeout(resetTimer);
        resetTimer = null;
      }
      btn.textContent = defaultLabel;
      btn.removeAttribute("data-copied");
      if (defaultAriaLabel !== null) {
        btn.setAttribute("aria-label", defaultAriaLabel);
      }
    };
    btn.addEventListener("click", () => {
      const value = getText();
      copyText(value).then((ok) => {
        if (resetTimer !== null) {
          window.clearTimeout(resetTimer);
        }
        if (ok) {
          btn.textContent = "Copied";
          btn.setAttribute("data-copied", "true");
          if (defaultAriaLabel !== null) {
            btn.setAttribute("aria-label", "Copied to clipboard");
          }
          announce("Copied to clipboard.");
        } else {
          btn.textContent = "Failed";
          btn.removeAttribute("data-copied");
          if (defaultAriaLabel !== null) {
            btn.setAttribute("aria-label", "Failed to copy");
          }
          announce("Could not copy to clipboard.");
        }
        resetTimer = window.setTimeout(reset, COPY_RESET_MS);
      });
    });
    return reset;
  }

  function initInstallSwitchers() {
    const switchers = document.querySelectorAll("[data-install-switcher]");
    for (const switcher of switchers) {
      const tabs = Array.from(switcher.querySelectorAll('[role="tab"][data-install-tab]'));
      const panels = Array.from(switcher.querySelectorAll('[role="tabpanel"][data-install-panel]'));
      if (tabs.length === 0 || panels.length === 0) {
        continue;
      }

      switcher.setAttribute("data-enhanced", "true");
      let resetCopy = null;

      const activate = (name, moveFocus) => {
        let activeTab = null;
        for (const tab of tabs) {
          const selected = tab.getAttribute("data-install-tab") === name;
          tab.setAttribute("aria-selected", selected ? "true" : "false");
          tab.setAttribute("tabindex", selected ? "0" : "-1");
          if (selected) {
            activeTab = tab;
          }
        }
        for (const panel of panels) {
          const match = panel.getAttribute("data-install-panel") === name;
          panel.hidden = !match;
        }
        if (resetCopy) {
          resetCopy();
        }
        if (moveFocus && activeTab instanceof HTMLElement) {
          activeTab.focus();
        }
      };

      for (let idx = 0; idx < tabs.length; idx += 1) {
        const tab = tabs[idx];
        const name = tab.getAttribute("data-install-tab");
        if (!name) {
          continue;
        }
        tab.addEventListener("click", () => {
          activate(name, false);
        });
        tab.addEventListener("keydown", (event) => {
          let targetIdx = -1;
          if (event.key === "ArrowRight") {
            targetIdx = (idx + 1) % tabs.length;
          } else if (event.key === "ArrowLeft") {
            targetIdx = (idx - 1 + tabs.length) % tabs.length;
          } else if (event.key === "Home") {
            targetIdx = 0;
          } else if (event.key === "End") {
            targetIdx = tabs.length - 1;
          }
          if (targetIdx === -1) {
            return;
          }
          event.preventDefault();
          const targetName = tabs[targetIdx].getAttribute("data-install-tab");
          if (targetName) {
            activate(targetName, true);
          }
        });
      }

      const defaultName = tabs.some((tab) => tab.getAttribute("data-install-tab") === "uv")
        ? "uv"
        : tabs[0].getAttribute("data-install-tab");
      if (defaultName) {
        activate(defaultName, false);
      }

      const copyBtn = switcher.querySelector("[data-install-copy]");
      if (copyBtn instanceof HTMLButtonElement) {
        const label = copyBtn.textContent ? copyBtn.textContent.trim() : "Copy";
        resetCopy = wireCopyButton(
          copyBtn,
          () => {
            const activePanel = panels.find((panel) => !panel.hidden);
            const code = activePanel ? activePanel.querySelector("code") : null;
            return code && code.textContent ? code.textContent.trimEnd() : "";
          },
          label,
        );
      }
    }
  }

  function initTimelineSteppers() {
    const steppers = document.querySelectorAll("[data-timeline-stepper]");
    for (const stepper of steppers) {
      const tabs = Array.from(stepper.querySelectorAll('[role="tab"][data-step]'));
      const panels = Array.from(stepper.querySelectorAll('[role="tabpanel"][data-timeline-panel]'));
      const prevBtn = stepper.querySelector("[data-timeline-prev]");
      const nextBtn = stepper.querySelector("[data-timeline-next]");
      const statusEl = stepper.querySelector("[data-timeline-status]");
      if (tabs.length === 0 || panels.length === 0) {
        continue;
      }

      stepper.setAttribute("data-enhanced", "true");
      let activeIndex = 0;

      const setStep = (idx, moveFocus) => {
        const bounded = Math.max(0, Math.min(tabs.length - 1, idx));
        activeIndex = bounded;
        const stepId = tabs[bounded].getAttribute("data-step") || String(bounded + 1);

        for (let i = 0; i < tabs.length; i += 1) {
          const selected = i === bounded;
          tabs[i].setAttribute("aria-selected", selected ? "true" : "false");
          tabs[i].setAttribute("tabindex", selected ? "0" : "-1");
        }
        for (const panel of panels) {
          panel.hidden = panel.getAttribute("data-timeline-panel") !== stepId;
        }
        stepper.setAttribute("data-active-step", String(bounded + 1));
        if (statusEl) {
          statusEl.textContent = `Step ${bounded + 1} of ${tabs.length}`;
        }
        const prevDisabled = bounded === 0;
        const nextDisabled = bounded === tabs.length - 1;
        const activeEl = document.activeElement;
        if (prevBtn instanceof HTMLButtonElement) {
          prevBtn.disabled = prevDisabled;
        }
        if (nextBtn instanceof HTMLButtonElement) {
          nextBtn.disabled = nextDisabled;
        }
        if (moveFocus && tabs[bounded] instanceof HTMLElement) {
          tabs[bounded].focus();
        } else if (prevDisabled && activeEl === prevBtn) {
          if (nextBtn instanceof HTMLButtonElement && !nextBtn.disabled) {
            nextBtn.focus();
          } else if (tabs[bounded] instanceof HTMLElement) {
            tabs[bounded].focus();
          }
        } else if (nextDisabled && activeEl === nextBtn) {
          if (prevBtn instanceof HTMLButtonElement && !prevBtn.disabled) {
            prevBtn.focus();
          } else if (tabs[bounded] instanceof HTMLElement) {
            tabs[bounded].focus();
          }
        }
      };

      for (let idx = 0; idx < tabs.length; idx += 1) {
        tabs[idx].addEventListener("click", () => {
          setStep(idx, false);
        });
        tabs[idx].addEventListener("keydown", (event) => {
          let targetIdx = -1;
          if (event.key === "ArrowRight") {
            targetIdx = (idx + 1) % tabs.length;
          } else if (event.key === "ArrowLeft") {
            targetIdx = (idx - 1 + tabs.length) % tabs.length;
          } else if (event.key === "Home") {
            targetIdx = 0;
          } else if (event.key === "End") {
            targetIdx = tabs.length - 1;
          }
          if (targetIdx === -1) {
            return;
          }
          event.preventDefault();
          setStep(targetIdx, true);
        });
      }

      if (prevBtn instanceof HTMLButtonElement) {
        prevBtn.addEventListener("click", () => {
          setStep(activeIndex - 1, false);
        });
      }
      if (nextBtn instanceof HTMLButtonElement) {
        nextBtn.addEventListener("click", () => {
          setStep(activeIndex + 1, false);
        });
      }

      setStep(0, false);
    }
  }

  function initCodeBlockCopyButtons() {
    const blocks = document.querySelectorAll("main pre:not([data-no-auto-copy])");
    for (const pre of blocks) {
      if (pre.closest(".code-frame")) {
        continue;
      }
      const code = pre.querySelector("code");
      const parent = pre.parentNode;
      if (!code || !parent) {
        continue;
      }

      const lang = pre.getAttribute("data-lang") || "Shell";
      const frame = document.createElement("div");
      frame.className = "code-frame";

      const bar = document.createElement("div");
      bar.className = "code-frame-bar";

      const langSpan = document.createElement("span");
      langSpan.className = "code-frame-lang";
      langSpan.textContent = lang;

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "copy-btn";
      btn.setAttribute("aria-label", `Copy ${lang} snippet`);
      btn.textContent = "Copy";

      bar.appendChild(langSpan);
      bar.appendChild(btn);

      parent.insertBefore(frame, pre);
      frame.appendChild(bar);
      frame.appendChild(pre);

      wireCopyButton(btn, () => (code.textContent || "").trimEnd(), "Copy");
    }
  }

  function initGlossaryTooltipGuards() {
    const terms = Array.from(document.querySelectorAll("a.term[data-term]"));
    if (terms.length === 0) {
      return;
    }
    const updateAlign = (el) => {
      el.removeAttribute("data-tip-dismissed");
      if (el.getBoundingClientRect().left + TOOLTIP_WIDTH_GUARD_PX > window.innerWidth) {
        el.setAttribute("data-tip-align", "right");
      } else {
        el.removeAttribute("data-tip-align");
      }
    };
    const clearDismissed = (el) => {
      el.removeAttribute("data-tip-dismissed");
    };
    for (const term of terms) {
      term.addEventListener("mouseenter", () => {
        updateAlign(term);
      });
      term.addEventListener("focus", () => {
        updateAlign(term);
      });
      term.addEventListener("mouseleave", () => {
        clearDismissed(term);
      });
      term.addEventListener("blur", () => {
        clearDismissed(term);
      });
    }
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") {
        return;
      }
      for (const term of terms) {
        if (term.matches(":hover, :focus-visible")) {
          term.setAttribute("data-tip-dismissed", "true");
        }
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    ensureAnnouncer();
    initInstallSwitchers();
    initTimelineSteppers();
    initCodeBlockCopyButtons();
    initGlossaryTooltipGuards();
  });
})();
