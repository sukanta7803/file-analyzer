/**
 * @file js/index.js
 * @description Handles the Light / Dark theme toggle on the home page.
 */

// ---------------------------------------------------------------------------
// Theme Palettes
// ---------------------------------------------------------------------------

const THEMES = {
  light: {
    buttonLabel: "Dark Mode",
    mainBg: "white",
    textColor: "black",
    reviewCardBg: "#D6DBFF",
    radarCardBg: "white",
    navbarBg: "#e8e9ff",
    navbarText: "black",
    accentHeading: "rgb(30, 30, 255)",
  },
  dark: {
    buttonLabel: "Light Mode",
    mainBg: "#323946",
    textColor: "white",
    reviewCardBg: "white",
    radarCardBg: "black",
    navbarBg: "black",
    navbarText: "white",
    accentHeading: "rgb(157, 157, 255)",
  },
};

// ---------------------------------------------------------------------------
// DOM References
// ---------------------------------------------------------------------------

const elements = {
  toggleButton: document.querySelector(".buttonDark"),
  navbar: document.querySelector("#navbar"),
  navLinks: document.querySelectorAll(".nav-button"),
  main: document.querySelector("main"),
  logo: document.querySelector(".logo"),
  tagline: document.querySelector(".tagline"),
  boxTaglines: document.querySelectorAll(
    ".box1Tagline, .box2Tagline, .box3Tagline",
  ),
  reviewsHeading: document.querySelector(".userreviewheading"),
  reviewsSection: document.querySelector(".user-reviews"),
  reviewCards: document.querySelectorAll(".reviewbox"),
  radarContainer: document.querySelector(".container-radar"),
  radarCard: document.querySelector(".card"),
  footer: document.querySelector(".footer"),
  disclaimer: document.querySelector(".disclaimer"),
};

// Track current active theme ("dark" matches initial CSS colors; button shows "Light Mode")
let currentTheme = "dark";

// ---------------------------------------------------------------------------
// Theme Switcher
// ---------------------------------------------------------------------------

/**
 * Applies either the "light" or "dark" color palette to the home page.
 *
 * @param {"light" | "dark"} themeName - The theme palette to apply.
 */
function applyTheme(themeName) {
  const theme = THEMES[themeName];

  // Page backgrounds and primary text
  elements.main.style.backgroundColor = theme.mainBg;
  elements.tagline.style.color = theme.textColor;
  elements.boxTaglines.forEach((el) => {
    el.style.color = theme.textColor;
  });

  // Reviews section and cards
  elements.reviewsSection.style.backgroundColor = theme.mainBg;
  elements.reviewCards.forEach((card) => {
    card.style.backgroundColor = theme.reviewCardBg;
    card.style.color = "black";
  });

  // Radar widget, footer, and navbar
  elements.radarContainer.style.backgroundColor = theme.mainBg;
  elements.radarCard.style.backgroundColor = theme.radarCardBg;
  elements.footer.style.backgroundColor = theme.mainBg;
  elements.disclaimer.style.color = theme.textColor;

  elements.navbar.style.backgroundColor = theme.navbarBg;
  elements.navbar.style.color = theme.navbarText;
  elements.navLinks.forEach((link) => {
    link.style.color = theme.navbarText;
  });

  // Headings and toggle button text
  elements.logo.style.color = theme.accentHeading;
  elements.reviewsHeading.style.color = theme.accentHeading;
  elements.toggleButton.innerText = theme.buttonLabel;
}

// Toggle between dark and light themes when the button is clicked
elements.toggleButton.addEventListener("click", () => {
  currentTheme = currentTheme === "dark" ? "light" : "dark";
  applyTheme(currentTheme);
});
