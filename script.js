(function () {
  "use strict";

  const SEVERITY_RANK = {
    low: 1,
    medium: 2,
    high: 3,
  };

  const SAMPLE_MESSAGES = {
    high: `Congratulations! Dear Candidate,

You have been pre-selected for a Work From Home Data Entry & Digital Marketing Internship with GlobalTech Solutions. No interview is required — guaranteed selection!

Stipend: Rs. 45,000 per week (only 1-2 hours daily, no experience required).

To confirm your internship slot and receive your offer letter, pay a refundable registration fee of Rs. 999 immediately via UPI / Google Pay within 2 hours, or your seat will be cancelled.

Also reply with your Aadhaar number, PAN card, and bank account details on WhatsApp: https://wa.me/919876543210

Contact HR: globaltech.hr.careers@gmail.com`,

    medium: `Hi Student,

We are hiring remote interns for our social media growth team. Stipend offered is up to ₹25,000 per week for part-time work with no experience required.

Please reach out to us on Telegram or email hiring.team.desk@gmail.com to get more details about the role and onboarding schedule.`,

    neutral: `Hello Ananya,

Thank you for applying for the Frontend Engineering Internship at Meridian Labs. Our engineering team reviewed your resume and portfolio and would like to invite you for a 45-minute technical interview next Tuesday at 3:00 PM IST.

Please confirm your availability by replying to this email (careers@meridianlabs.example) or through our official careers portal. Note that Meridian Labs never charges any registration or training fee during the hiring process.

Best regards,
Talent Acquisition Team
Meridian Labs`,
  };

  const NEGATION_PATTERN =
    /\b(?:no|not|never|without(?:\s+any)?|zero|free\s+of|don['’]?t|do\s+not|does\s+not|won['’]?t|will\s+not|would\s+not|should\s+not|shouldn['’]?t|must\s+not|mustn['’]?t|avoid|stop\s+sharing)\b[^.!?;:\n]{0,68}$/i;

  const POST_WAIVER_PATTERN =
    /^\s*(?:[:=-]?\s*(?:rs\.?|inr|₹|\$)?\s*0+(?:\.0+)?\b|\b(?:is|are)\s+(?:waived|free|not\s+required|zero|nil)\b|\b(?:not\s+required|waived|free\s+of\s+(?:cost|charge))\b)/i;

  // Rules are weighted by potential harm and specificity.
  // Supporting/contextual clues carry low weight; direct financial or identity demands carry high weight.
  const RULES = [
    {
      id: "upfront_fee",
      title: "Registration or Upfront Fee Request",
      severity: "high",
      weight: 38,
      allowNegationCheck: true,
      allowWaiverCheck: true,
      explanation:
        "Legitimate employers do not ask internship candidates to pay registration, training, security, onboarding, or certificate fees to receive an offer or begin working.",
      patterns: [
        /\b(?:registration|training|processing|security|enrollment|enrolment|onboarding|application|admission|certificate|verification|joining)\s+(?:fee|fees|deposit|charge|charges|payment)\b/gi,
        /\brefundable\s+(?:fee|fees|deposit|charge|charges|payment)\b/gi,
        /\b(?:pay|paying|deposit|transfer)\s+(?:an?\s+)?(?:upfront|nominal|small|mandatory|refundable)\s*(?:fee|fees|deposit|charges?|amount)\b/gi,
        /\b(?:pay|paying)\s+(?:an?\s+|the\s+)?(?:fee|fees|deposit|charges?)\b/gi,
        /\b(?:pay|deposit)\s+(?:rs\.?|inr|₹|\$|usd)\s*[1-9][\d,]*/gi,
        /\bfee\s+of\s+(?:rs\.?|inr|₹|\$|usd)\s*[1-9][\d,]*/gi,
        /\bcharges?\s+apply\b/gi,
      ],
      recommendation:
        "Never pay registration, training, deposit, or certificate fees to receive an internship offer or start work.",
    },
    {
      id: "sensitive_info",
      title: "Request for Sensitive Personal or Banking Information",
      severity: "high",
      weight: 38,
      allowNegationCheck: true,
      explanation:
        "Sharing OTPs, passwords, card/CVV numbers, bank account details, or government ID numbers in chat or informal emails exposes you to identity theft and financial fraud.",
      patterns: [
        /\b(?:share|send|provide|submit|enter|give|forward|tell|reply\s+with|verify)\s+(?:us\s+|me\s+)?(?:your\s+|the\s+)?(?:otp|one[\s-]time\s+password|verification\s+code|login\s+password|account\s+password|ifsc|bank\s+account|account\s+number|kyc\s+documents?|id\s+proof|aadhaar|aadhar|pan\s+card|passport\s+number|ssn|social\s+security(?:\s+number)?)\b/gi,
        /\b(?:atm\s+pin|cvv|net\s*banking\s+password|bank\s+password|account\s+password|debit\s+card\s+number|credit\s+card\s+number|card\s+number|routing\s+number)\b/gi,
        /\b(?:aadhaar|aadhar)\s+(?:number|card|copy|front|back|photo)\b/gi,
        /\bpan\s+(?:card|number|copy|photo)\b/gi,
        /\b(?:passport\s+number|social\s+security\s+number|\bssn\b)\b/gi,
        /\bbank\s+account\s+details?\b/gi,
      ],
      recommendation:
        "Never share OTPs, passwords, card/CVV numbers, bank details, or government ID documents until an offer is formally verified.",
    },
    {
      id: "payment_demand",
      title: "Direct Payment or Unusual Transfer Method",
      severity: "high",
      weight: 32,
      allowNegationCheck: true,
      explanation:
        "Demanding payment via UPI, QR codes, mobile wallets, cryptocurrency, gift cards, or wire transfers is a major indicator of advance-fee fraud because such transfers are hard to reverse.",
      patterns: [
        /\b(?:send|transfer|pay|deposit)\s+(?:the\s+)?money\b/gi,
        /\bscan\s+(?:the\s+|this\s+)?qr(?:\s+code)?\b/gi,
        /\b(?:gift\s+cards?|wire\s+transfer|western\s+union|moneygram)\b/gi,
        /\b(?:pay|send|transfer|deposit|fee|fees|payment)\b.{0,45}\b(?:crypto(?:currency)?|bitcoin|btc|usdt|ethereum)\b/gi,
        /\b(?:crypto(?:currency)?|bitcoin|btc|usdt|ethereum)\b.{0,40}\b(?:wallet\s+address|transfer|deposit|payment|fee|fees|pay\s+in)\b/gi,
        /\b(?:pay|fee|fees|send|deposit|transfer|charge)\b.{0,55}\b(?:upi|gpay|google\s+pay|phonepe|paytm|qr\s+code|payment\s+link)\b/gi,
        /\b(?:upi|gpay|google\s+pay|phonepe|paytm|payment\s+link)\b.{0,55}\b(?:pay|fee|fees|send|deposit|transfer|charge|immediately|confirm|slot)\b/gi,
      ],
      recommendation:
        "Do not scan payment QR codes, click unsolicited payment links, or transfer funds through UPI, wallets, crypto, wire transfers, or gift cards.",
    },
    {
      id: "task_or_check_scam",
      title: "Equipment, Check, or Prepaid Task Pattern",
      severity: "high",
      weight: 30,
      allowNegationCheck: true,
      explanation:
        "Common scams instruct interns to deposit a fake check, buy equipment from a specified vendor, or complete 'prepaid' rating, review, or recharge tasks for commission.",
      patterns: [
        /\b(?:mobile\s+check\s+deposit|deposit\s+(?:this|a|the)\s+check|buy\s+(?:a\s+)?laptop\s+from|purchase\s+equipment\s+from|prepaid\s+tasks?|rating\s+tasks?|review\s+tasks?|recharge\s+your\s+account|commission\s+per\s+task|like\s+and\s+subscribe)\b/gi,
        /\bvendor\s+will\s+send\b/gi,
      ],
      recommendation:
        "Be cautious of offers involving check deposits, vendor equipment purchases, or 'prepaid' rating/review tasks.",
    },
    {
      id: "guaranteed_selection",
      title: "Guaranteed Selection or No-Interview Claim",
      severity: "high",
      weight: 22,
      allowNegationCheck: true,
      explanation:
        "Genuine employers evaluate candidates before extending an offer. Promises of 100% guaranteed placement, pre-selection, or hiring without any interview are common bait used to rush applicants.",
      patterns: [
        /\b(?:guaranteed\s+(?:selection|internship|job|placement|offer)|100%\s+(?:placement|guaranteed|selection|job)|direct\s+selection|instant\s+(?:offer|selection)|pre[\s-]?selected|automatically\s+selected|confirmed\s+selection)\b/gi,
        /\b(?:no|without(?:\s+any)?|skip(?:\s+the)?)\s+interviews?\b/gi,
      ],
      recommendation:
        "Question any message promising guaranteed placement or skipping interviews—legitimate teams have a transparent selection process.",
    },
    {
      id: "urgent_payment_pressure",
      title: "Urgent Payment or High-Pressure Deadline",
      severity: "medium",
      weight: 20,
      allowNegationCheck: true,
      explanation:
        "Artificial urgency and cancellation threats push students to act impulsively before checking the company or consulting a mentor. Normal scheduling windows (like 24–48 hours for interviews) are not flagged.",
      patterns: [
        /\b(?:urgent\s+payment|pay\s+immediately|pay\s+now|pay\s+asap|immediate\s+payment|immediate\s+action\s+required)\b/gi,
        /\b(?:(?:pay|confirm|respond|reply|register)\s+)?within\s+(?:[1-9]|1[0-2])\s*(?:hours?|hrs?)\b/gi,
        /\b(?:(?:pay|confirm|respond|reply|register)\s+)?within\s+\d+\s*(?:mins?|minutes?)\b/gi,
        /\b(?:offer\s+expires?\s+(?:in\s+\d+\s*(?:mins?|minutes?|hours?|hrs?)|today|soon)|last\s+chance|only\s+\d+\s*(?:seats?|slots?)\s+left|act\s+fast|hurry\s+up|deadline\s+today|seat\s+will\s+be\s+cancelled|slot\s+will\s+be\s+cancelled)\b/gi,
      ],
      recommendation:
        "Take your time. Legitimate recruiters will not pressure you to pay immediately or lose your seat within a couple of hours.",
    },
    {
      id: "unrealistic_salary",
      title: "Unrealistic Stipend or Easy-Money Promise",
      severity: "medium",
      weight: 20,
      allowNegationCheck: false,
      explanation:
        "Exceptionally high weekly or daily pay for simple tasks (like data entry or minimal daily hours) is a frequent lure used in fake internship and task scams.",
      patterns: [
        /\b(?:easy\s+money|guaranteed\s+income|unlimited\s+earning|fixed\s+income\s+without\s+work|earn\s+from\s+home\s+effortlessly)\b/gi,
        /(?:rs\.?|inr|₹)\s*(?:[1-9]\d{4,}|[1-9]\d{0,2},\d{3}(?:,\d{3})*)\s*(?:per|\/|a)\s*(?:day|week)\b/gi,
        /(?:\$|usd\s*)\s*(?:[5-9]\d{2,}|[1-9]\d{0,2},\d{3,})\s*(?:per|\/|a)\s*(?:day|week)\b/gi,
        /\b(?:earn|stipend|salary|income)\b.{0,55}\b(?:per\s+day|per\s+week|daily|weekly)\b.{0,55}\bno\s+(?:experience|skills?)\s+required\b/gi,
        /\b(?:data\s+entry|copy[\s-]+paste|typing\s+(?:job|work))\b.{0,50}\b(?:earn|stipend|salary|per\s+week|per\s+day)\b/gi,
      ],
      recommendation:
        "Compare the promised stipend against typical internship ranges for the role and location. If the pay sounds too good to be true, verify carefully.",
    },
    {
      id: "personal_email",
      title: "Personal Email Domain Used for Hiring",
      severity: "medium",
      weight: 14,
      allowNegationCheck: true,
      explanation:
        "Established companies normally email candidates from an official corporate domain (for example, careers@company.com). Free Gmail/Yahoo/Outlook addresses warrant extra verification, though very small startups occasionally use them.",
      patterns: [
        /\b[a-z0-9._%+-]+@(?:gmail|yahoo|outlook|hotmail|rediffmail|ymail|protonmail)\.com\b/gi,
      ],
      recommendation:
        "Check whether the recruiter's email domain matches the company's official website. If it uses a free email provider, verify the recruiter independently.",
    },
    {
      id: "informal_messaging",
      title: "Informal Messaging Channel",
      severity: "low",
      weight: 10,
      allowNegationCheck: true,
      explanation:
        "Official internship interviews and offers usually stay on email or career portals. Being asked to move hiring entirely onto WhatsApp, Telegram, Signal, or DMs reduces accountability and makes impersonation easier.",
      patterns: [
        /\b(?:whatsapp|telegram|dm\s+us|inbox\s+me)\b/gi,
        /\b(?:on|via|through|message\s+on|reach\s+out\s+on|contact\s+on)\s+signal\b|\bsignal\s+(?:app|chat|group|number)\b/gi,
      ],
      recommendation:
        "Avoid conducting official hiring or sending documents solely on WhatsApp, Telegram, or Signal.",
    },
    {
      id: "shortened_link",
      title: "Shortened or Third-Party Application Link",
      severity: "low",
      weight: 8,
      allowNegationCheck: false,
      explanation:
        "Shortened URLs and third-party forms mask the destination website, making it harder to tell whether you are visiting the real company careers portal before clicking.",
      patterns: [
        /\b(?:bit\.ly|tinyurl\.com|rb\.gy|cutt\.ly|shorturl\.at|t\.me|wa\.me|forms\.gle)\/[^\s)]*[^\s).,;:!?]/gi,
      ],
      recommendation:
        "Avoid clicking unfamiliar shortened links. Instead, search for the company name directly and open its official careers page.",
    },
    {
      id: "generic_mass_greeting",
      title: "Generic Mass-Message Greeting or Language",
      severity: "low",
      weight: 6,
      allowNegationCheck: false,
      explanation:
        "Mass-forwarded scam messages often omit your name and specific role details, using vague greetings like 'Dear Candidate' or urging you to forward the message.",
      patterns: [
        /\bdear\s+(?:candidate|student|applicant|job\s*seeker)\b/gi,
        /\bcongratulations[!.]?\s+(?:you\s+(?:are|have\s+been)\s+(?:selected|shortlisted))\b/gi,
        /\bforward\s+this\s+message\b/gi,
      ],
      recommendation:
        "Watch for generic greetings that omit your name, the specific role description, or verifiable recruiter contact details.",
    },
  ];

  const BASE_RECOMMENDATIONS = [
    "Verify the company independently using its official website, LinkedIn page, and registered business details—never rely solely on links inside the message.",
    "Cross-check the opportunity with your college placement cell, career center, or a trusted mentor before accepting.",
    "Confirm the recruiter's name and role on LinkedIn and check that their email address uses the company's official domain.",
  ];

  // Check if a match is negated earlier in the SAME sentence (allows commas inside lists like "Never share OTP, CVV, or bank details")
  function isNegated(text, matchIndex) {
    const sentenceStart = Math.max(
      text.lastIndexOf(".", matchIndex - 1),
      text.lastIndexOf("!", matchIndex - 1),
      text.lastIndexOf("?", matchIndex - 1),
      text.lastIndexOf(";", matchIndex - 1),
      text.lastIndexOf(":", matchIndex - 1),
      text.lastIndexOf("\n", matchIndex - 1)
    );
    const lookbackStart = Math.max(sentenceStart + 1, matchIndex - 75);
    const prefix = text.slice(lookbackStart, matchIndex);
    return NEGATION_PATTERN.test(prefix);
  }

  // Check if a fee mention is immediately marked free, zero, or waived (e.g., "Application fee: ₹0" or "Registration fee is waived")
  function isWaivedAfter(text, matchEnd) {
    const suffix = text.slice(matchEnd, Math.min(text.length, matchEnd + 36));
    return POST_WAIVER_PATTERN.test(suffix);
  }

  function normalizeSnippet(snippet) {
    return snippet.replace(/\s+/g, " ").trim();
  }

  // Merge overlapping match ranges, keeping the highest severity for highlight styling
  function mergeRanges(ranges) {
    if (!ranges.length) return [];
    const sorted = [...ranges].sort((a, b) => a.start - b.start || b.end - a.end);
    const merged = [{ ...sorted[0] }];

    for (let i = 1; i < sorted.length; i++) {
      const current = sorted[i];
      const prev = merged[merged.length - 1];

      if (current.start <= prev.end) {
        prev.end = Math.max(prev.end, current.end);
        if (SEVERITY_RANK[current.severity] > SEVERITY_RANK[prev.severity]) {
          prev.severity = current.severity;
        }
      } else {
        merged.push({ ...current });
      }
    }
    return merged;
  }

  function analyzeMessage(text) {
    const detected = [];
    const highlightRanges = [];
    let rawScore = 0;
    let highSeverityCount = 0;

    for (const rule of RULES) {
      const uniqueMatches = [];
      const seenLower = new Set();

      for (const regex of rule.patterns) {
        const re = new RegExp(regex.source, regex.flags);
        let match;

        while ((match = re.exec(text)) !== null) {
          const matchedText = match[0];
          const start = match.index;
          const end = start + matchedText.length;

          if (matchedText.length === 0) {
            re.lastIndex++;
            continue;
          }

          if (rule.allowNegationCheck && isNegated(text, start)) {
            continue;
          }

          if (rule.allowWaiverCheck && isWaivedAfter(text, end)) {
            continue;
          }

          highlightRanges.push({
            start,
            end,
            severity: rule.severity,
          });

          const normalized = normalizeSnippet(matchedText);
          const key = normalized.toLowerCase();
          if (!seenLower.has(key) && uniqueMatches.length < 4) {
            seenLower.add(key);
            uniqueMatches.push(normalized);
          }
        }
      }

      if (uniqueMatches.length > 0) {
        rawScore += rule.weight;
        if (rule.severity === "high") {
          highSeverityCount++;
        }
        detected.push({
          id: rule.id,
          title: rule.title,
          severity: rule.severity,
          weight: rule.weight,
          explanation: rule.explanation,
          recommendation: rule.recommendation,
          matches: uniqueMatches,
        });
      }
    }

    // Sort indicators by severity (high -> medium -> low), then weight
    detected.sort((a, b) => {
      const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      return rankDiff !== 0 ? rankDiff : b.weight - a.weight;
    });

    const score = Math.min(100, rawScore);

    let level = "low";
    let label = "Low Risk";
    let summary = "";

    if (score >= 55 || highSeverityCount >= 2) {
      level = "high";
      label = "High Risk";
      summary =
        "Multiple strong warning indicators or a high weighted score were detected. Treat this as a serious risk warning—not confirmed fraud—avoid sending money or sensitive IDs, and verify the company independently before acting.";
    } else if (score >= 20 || highSeverityCount === 1) {
      level = "medium";
      label = "Medium Risk";
      summary =
        "One or more notable warning indicators were found. These are risk clues to investigate carefully—not proof of fraud or legitimacy. Verify the recruiter and role through official channels before replying.";
    } else if (detected.length > 0) {
      level = "low";
      label = "Low Risk";
      summary =
        "Only minor supporting indicators were found. While no major red flags triggered, always verify the company independently before sharing personal information.";
    } else {
      level = "low";
      label = "Low Risk";
      summary =
        "No common keyword or pattern-based indicators were detected. Remember that a low score never proves an internship is genuine—always verify the company independently.";
    }

    // Build tailored recommendations without duplicates
    const recommendations = [];
    for (const item of detected) {
      if (item.recommendation && !recommendations.includes(item.recommendation)) {
        recommendations.push(item.recommendation);
      }
    }
    for (const tip of BASE_RECOMMENDATIONS) {
      if (!recommendations.includes(tip)) {
        recommendations.push(tip);
      }
    }

    return {
      score,
      level,
      label,
      summary,
      indicators: detected,
      highlightRanges: mergeRanges(highlightRanges),
      recommendations,
    };
  }

  // Safe SVG icon paths (viewBox 0 0 24 24) per rule category
  const RULE_ICON_PATHS = {
    upfront_fee: ["M3 7.5H21V17.5H3V7.5Z", "M12 10.5A2 2 0 1 0 12 14.5A2 2 0 1 0 12 10.5Z"],
    payment_demand: ["M4 8H20V17H4V8Z", "M4 11.5H20", "M7.5 14.5H10.5"],
    sensitive_info: ["M5 10.5H19V19.5H5V10.5Z", "M8 10.5V7.5A4 4 0 0 1 16 7.5V10.5"],
    task_or_check_scam: ["M5 6.5H19V18.5H5V6.5Z", "M8.5 11L10.8 13.3L15.5 8.8"],
    guaranteed_selection: ["M12 3.5L14.5 8.5L20 9.3L16 13.1L17 18.6L12 16L7 18.6L8 13.1L4 9.3L9.5 8.5L12 3.5Z"],
    urgent_payment_pressure: ["M12 4.5A7.5 7.5 0 1 0 12 19.5A7.5 7.5 0 1 0 12 4.5Z", "M12 8V12.2L15 13.8"],
    unrealistic_salary: ["M4 16.5L9.5 11L13 14.5L20 7.5", "M15 7.5H20V12.5"],
    personal_email: ["M4 7.5H20V17.5H4V7.5Z", "M4 8L12 13.5L20 8"],
    informal_messaging: ["M4 6.5H20V16H12.5L8 19.5V16H4V6.5Z", "M8 11H16"],
    shortened_link: ["M10 14L14 10", "M11 7L13 5A3.5 3.5 0 0 1 18 10L16 12", "M13 17L11 19A3.5 3.5 0 0 1 6 14L8 12"],
    generic_mass_greeting: ["M4 7.5H20V17.5H4V7.5Z", "M4 8L12 13.5L20 8"],
  };

  function createIndicatorIcon(ruleId) {
    const wrap = document.createElement("span");
    wrap.className = "indicator-icon-wrap";
    wrap.setAttribute("aria-hidden", "true");

    if (typeof document.createElementNS === "function") {
      const svgNS = "http://www.w3.org/2000/svg";
      const svg = document.createElementNS(svgNS, "svg");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("width", "18");
      svg.setAttribute("height", "18");
      svg.setAttribute("fill", "none");

      const paths = RULE_ICON_PATHS[ruleId] || ["M12 4L20 19H4L12 4Z", "M12 10V14"];
      for (const d of paths) {
        const pathEl = document.createElementNS(svgNS, "path");
        pathEl.setAttribute("d", d);
        pathEl.setAttribute("stroke", "currentColor");
        pathEl.setAttribute("stroke-width", "1.8");
        pathEl.setAttribute("stroke-linecap", "round");
        pathEl.setAttribute("stroke-linejoin", "round");
        svg.appendChild(pathEl);
      }
      wrap.appendChild(svg);
    }

    return wrap;
  }

  // DOM Elements
  const siteHeader = document.getElementById("siteHeader");
  const menuToggle = document.getElementById("menuToggle");
  const navMenu = document.getElementById("navMenu");
  const navLinks = document.querySelectorAll(".nav-link");

  const form = document.getElementById("analyzerForm");
  const messageInput = document.getElementById("messageInput");
  const charCount = document.getElementById("charCount");
  const validationMessage = document.getElementById("validationMessage");
  const clearBtn = document.getElementById("clearBtn");
  const sampleButtons = document.querySelectorAll(".sample-btn");

  const resultSection = document.getElementById("resultSection");
  const riskBadge = document.getElementById("riskBadge");
  const riskBadgeText = document.getElementById("riskBadgeText");
  const scoreValue = document.getElementById("scoreValue");
  const scoreMeter = document.getElementById("scoreMeter");
  const scoreFill = document.getElementById("scoreFill");
  const riskSummary = document.getElementById("riskSummary");

  const statIndicators = document.getElementById("statIndicators");
  const statHigh = document.getElementById("statHigh");
  const statWords = document.getElementById("statWords");

  const noIndicatorsBox = document.getElementById("noIndicatorsBox");
  const indicatorsContainer = document.getElementById("indicatorsContainer");
  const indicatorCount = document.getElementById("indicatorCount");
  const indicatorsList = document.getElementById("indicatorsList");

  const highlightDetails = document.getElementById("highlightDetails");
  const highlightedMessage = document.getElementById("highlightedMessage");
  const recommendationsList = document.getElementById("recommendationsList");

  function updateCounts() {
    const raw = messageInput.value;
    const chars = raw.length;
    const trimmed = raw.trim();
    const words = trimmed ? trimmed.split(/\s+/).length : 0;
    charCount.textContent = `${chars} ${chars === 1 ? "character" : "characters"} · ${words} ${
      words === 1 ? "word" : "words"
    }`;
  }

  function showValidationError(message) {
    validationMessage.textContent = message;
    validationMessage.hidden = false;
    messageInput.classList.add("input-invalid");
    messageInput.setAttribute("aria-invalid", "true");
    messageInput.focus();
  }

  function clearValidationError() {
    validationMessage.textContent = "";
    validationMessage.hidden = true;
    messageInput.classList.remove("input-invalid");
    messageInput.removeAttribute("aria-invalid");
  }

  function renderHighlightedText(text, ranges) {
    highlightedMessage.textContent = "";
    if (!ranges.length) {
      highlightDetails.hidden = true;
      highlightDetails.open = false;
      return;
    }

    const fragment = document.createDocumentFragment();
    let cursor = 0;

    for (const range of ranges) {
      if (range.start > cursor) {
        fragment.appendChild(document.createTextNode(text.slice(cursor, range.start)));
      }
      const mark = document.createElement("mark");
      mark.className = `flagged-mark severity-${range.severity}`;
      mark.textContent = text.slice(range.start, range.end);
      fragment.appendChild(mark);
      cursor = range.end;
    }

    if (cursor < text.length) {
      fragment.appendChild(document.createTextNode(text.slice(cursor)));
    }

    highlightedMessage.appendChild(fragment);
    highlightDetails.hidden = false;
    highlightDetails.open = false;
  }

  function renderResult(analysis, originalText) {
    // Risk stripe & badge
    resultSection.setAttribute("data-risk", analysis.level);
    riskBadge.className = `risk-badge risk-${analysis.level}`;
    riskBadgeText.textContent = analysis.label;

    // Score bar
    scoreValue.textContent = `${analysis.score} / 100`;
    scoreMeter.setAttribute("aria-valuenow", String(analysis.score));
    scoreFill.className = `meter-fill risk-${analysis.level}`;
    scoreFill.style.width = `${analysis.score}%`;

    // Summary
    riskSummary.textContent = analysis.summary;

    // Metric tiles
    if (statIndicators) {
      statIndicators.textContent = String(analysis.indicators.length);
    }
    if (statHigh) {
      const highCount = analysis.indicators.filter((item) => item.severity === "high").length;
      statHigh.textContent = String(highCount);
    }
    if (statWords) {
      const trimmed = originalText.trim();
      statWords.textContent = String(trimmed ? trimmed.split(/\s+/).length : 0);
    }

    // Indicators vs Neutral notice
    indicatorsList.textContent = "";
    if (analysis.indicators.length === 0) {
      noIndicatorsBox.hidden = false;
      indicatorsContainer.hidden = true;
    } else {
      noIndicatorsBox.hidden = true;
      indicatorsContainer.hidden = false;
      indicatorCount.textContent = `${analysis.indicators.length} ${
        analysis.indicators.length === 1 ? "indicator" : "indicators"
      } found`;

      const listFrag = document.createDocumentFragment();
      for (const item of analysis.indicators) {
        const li = document.createElement("li");
        li.className = `indicator-item severity-${item.severity}`;

        const iconWrap = createIndicatorIcon(item.id);
        const body = document.createElement("div");
        body.className = "indicator-body";

        const top = document.createElement("div");
        top.className = "indicator-top";

        const title = document.createElement("span");
        title.className = "indicator-title";
        title.textContent = item.title;

        const metaPills = document.createElement("span");
        metaPills.className = "indicator-meta-pills";

        const weightPill = document.createElement("span");
        weightPill.className = "weight-pill";
        weightPill.textContent = `+${item.weight} pts`;

        const severityTag = document.createElement("span");
        severityTag.className = `severity-tag severity-${item.severity}`;
        severityTag.textContent = `${item.severity} severity`;

        metaPills.appendChild(weightPill);
        metaPills.appendChild(severityTag);

        top.appendChild(title);
        top.appendChild(metaPills);

        const desc = document.createElement("p");
        desc.className = "indicator-desc";
        const whyLabel = document.createElement("span");
        whyLabel.className = "why-label";
        whyLabel.textContent = "Why it matters: ";
        desc.appendChild(whyLabel);
        desc.appendChild(document.createTextNode(item.explanation));

        body.appendChild(top);
        body.appendChild(desc);

        if (item.matches.length > 0) {
          const matchesWrap = document.createElement("div");
          matchesWrap.className = "matched-phrases";

          const matchesLabel = document.createElement("span");
          matchesLabel.className = "matched-label";
          matchesLabel.textContent =
            item.matches.length === 1 ? "Exact phrase detected:" : "Exact phrases detected:";
          matchesWrap.appendChild(matchesLabel);

          for (const snippet of item.matches) {
            const chip = document.createElement("span");
            chip.className = "match-chip";
            chip.textContent = `"${snippet}"`;
            matchesWrap.appendChild(chip);
          }
          body.appendChild(matchesWrap);
        }

        li.appendChild(iconWrap);
        li.appendChild(body);
        listFrag.appendChild(li);
      }
      indicatorsList.appendChild(listFrag);
    }

    // Highlighted message preview
    renderHighlightedText(originalText, analysis.highlightRanges);

    // Recommendations
    recommendationsList.textContent = "";
    const recFrag = document.createDocumentFragment();
    for (const tip of analysis.recommendations) {
      const li = document.createElement("li");
      li.textContent = tip;
      recFrag.appendChild(li);
    }
    recommendationsList.appendChild(recFrag);

    // Show section and scroll smoothly into view
    resultSection.hidden = false;
    // Trigger subtle reflow to replay animation on consecutive checks
    resultSection.style.animation = "none";
    void resultSection.offsetHeight;
    resultSection.style.animation = "";

    resultSection.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function handleAnalyze() {
    const text = messageInput.value;
    if (!text.trim()) {
      resultSection.hidden = true;
      showValidationError("Please paste an internship message before clicking Analyze Message.");
      return;
    }

    clearValidationError();
    const result = analyzeMessage(text);
    renderResult(result, text);
  }

  function handleClear() {
    messageInput.value = "";
    updateCounts();
    clearValidationError();
    resultSection.hidden = true;
    resultSection.removeAttribute("data-risk");
    indicatorsList.textContent = "";
    recommendationsList.textContent = "";
    highlightedMessage.textContent = "";
    highlightDetails.hidden = true;
    highlightDetails.open = false;
    scoreFill.style.width = "0%";
    if (statIndicators) statIndicators.textContent = "0";
    if (statHigh) statHigh.textContent = "0";
    if (statWords) statWords.textContent = "0";
    messageInput.focus();
  }

  function closeMobileMenu() {
    if (navMenu && menuToggle) {
      navMenu.classList.remove("is-open");
      menuToggle.setAttribute("aria-expanded", "false");
    }
  }

  if (menuToggle && navMenu) {
    menuToggle.addEventListener("click", function () {
      const isExpanded = menuToggle.getAttribute("aria-expanded") === "true";
      menuToggle.setAttribute("aria-expanded", String(!isExpanded));
      navMenu.classList.toggle("is-open", !isExpanded);
    });
  }

  navLinks.forEach(function (link) {
    link.addEventListener("click", function () {
      navLinks.forEach((item) => item.classList.remove("active"));
      link.classList.add("active");
      closeMobileMenu();
    });
  });

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("scroll", function () {
      if (siteHeader) {
        siteHeader.classList.toggle("scrolled", window.scrollY > 12);
      }
    }, { passive: true });

    window.addEventListener("resize", function () {
      if (window.innerWidth > 768) {
        closeMobileMenu();
      }
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        closeMobileMenu();
      }
    });
  }

  // Event listeners
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    handleAnalyze();
  });

  clearBtn.addEventListener("click", handleClear);

  messageInput.addEventListener("input", function () {
    updateCounts();
    if (messageInput.value.trim()) {
      clearValidationError();
    }
  });

  messageInput.addEventListener("keydown", function (event) {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      handleAnalyze();
    }
  });

  sampleButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const key = btn.getAttribute("data-sample");
      if (SAMPLE_MESSAGES[key]) {
        messageInput.value = SAMPLE_MESSAGES[key];
        updateCounts();
        clearValidationError();
        handleAnalyze();
      }
    });
  });

  // Initial count sync
  updateCounts();
})();
