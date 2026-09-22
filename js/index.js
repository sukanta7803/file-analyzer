/**
 * @file index.js
 * @description Dark / Light mode toggle for the SentinelSecure landing page (index.html).
 *
 * Behaviour:
 *  - Default state is Dark Mode (page styles are dark by default in style.css).
 *  - Clicking the toggle button switches all themed elements to Light Mode colours.
 *  - Clicking again restores Dark Mode colours.
 *  - The button label updates to reflect the mode the click will switch TO.
 */

// ── Element Cache ─────────────────────────────────────────────────────────────
// Cache all the DOM elements that need re-theming in one object so we avoid
// calling querySelector repeatedly throughout the toggle logic.
const el = {
  button:           document.querySelector(".buttonDark"),
  main:             document.querySelector("main"),
  tagline:          document.querySelector(".tagline"),
  box1Tagline:      document.querySelector(".box1Tagline"),
  box2Tagline:      document.querySelector(".box2Tagline"),
  box3Tagline:      document.querySelector(".box3Tagline"),
  userReviews:      document.querySelector(".user-reviews"),
  review1:          document.querySelector(".review1"),
  review2:          document.querySelector(".review2"),
  review3:          document.querySelector(".review3"),
  review4:          document.querySelector(".review4"),
  footer:           document.querySelector(".footer"),
  disclaimer:       document.querySelector(".disclaimer"),
  containerRadar:   document.querySelector(".container-radar"),
  card:             document.querySelector(".card"),
  navbar:           document.querySelector("#navbar"),
  logo:             document.querySelector(".logo"),
  userReviewHeading: document.querySelector(".userreviewheading"),
  navButtons:       document.querySelectorAll(".nav-button"),
};

// ── Theme Colour Palettes ────────────────────────────────────────────────────
// Define both themes as plain objects so they can be applied or reversed
// cleanly without duplicating logic.

const THEMES = {
  light: {
    mainBg:          "white",
    taglineColor:    "black",
    boxTaglineColor: "black",
    reviewsBg:       "white",
    reviewBg:        "#D6DBFF",
    reviewColor:     "black",
    footerBg:        "white",
    disclaimerColor: "black",
    radarBg:         "white",
    cardBg:          "white",
    navbarBg:        "#e8e9ff",
    navbarColor:     "black",
    navButtonColor:  "black",
    logoColor:       "rgb(30, 30, 255)",
    buttonLabel:     "Dark Mode",
  },
  dark: {
    mainBg:          "#323946",
    taglineColor:    "white",
    boxTaglineColor: "white",
    reviewsBg:       "#323946",
    reviewBg:        "white",
    reviewColor:     "black",
    footerBg:        "#323946",
    disclaimerColor: "white",
    radarBg:         "#323946",
    cardBg:          "black",
    navbarBg:        "black",
    navbarColor:     "white",
    navButtonColor:  "white",
    logoColor:       "rgb(157, 157, 255)",
    buttonLabel:     "Light Mode",
  },
};

// ── Theme Application ─────────────────────────────────────────────────────────

/**
 * Applies the given theme object to all cached DOM elements.
 *
 * @param {object} theme - One of the THEMES.light or THEMES.dark objects.
 */
function applyTheme(theme) {
  el.main.style.backgroundColor          = theme.mainBg;
  el.tagline.style.color                 = theme.taglineColor;
  el.box1Tagline.style.color             = theme.boxTaglineColor;
  el.box2Tagline.style.color             = theme.boxTaglineColor;
  el.box3Tagline.style.color             = theme.boxTaglineColor;
  el.userReviews.style.backgroundColor   = theme.reviewsBg;
  el.footer.style.backgroundColor        = theme.footerBg;
  el.disclaimer.style.color              = theme.disclaimerColor;
  el.containerRadar.style.backgroundColor = theme.radarBg;
  el.card.style.backgroundColor          = theme.cardBg;
  el.navbar.style.backgroundColor        = theme.navbarBg;
  el.navbar.style.color                  = theme.navbarColor;
  el.logo.style.color                    = theme.logoColor;
  el.userReviewHeading.style.color       = theme.logoColor;
  el.button.innerText                    = theme.buttonLabel;

  // Apply same background and text colour to all four review cards
  [el.review1, el.review2, el.review3, el.review4].forEach((review) => {
    review.style.backgroundColor = theme.reviewBg;
    review.style.color           = theme.reviewColor;
  });

  // Apply text colour to all navbar anchor links
  el.navButtons.forEach((btn) => {
    btn.style.color = theme.navButtonColor;
  });
}

// ── Toggle State ──────────────────────────────────────────────────────────────

/**
 * Tracks the currently active mode.
 * Starts as "Light" because clicking the button (initially labelled "Light Mode")
 * should switch away from the default dark styling.
 */
let currentMode = "Light";

// ── Toggle Handler ────────────────────────────────────────────────────────────

el.button.addEventListener("click", () => {
  if (currentMode === "Light") {
    // Switch from dark (default CSS) to light mode
    applyTheme(THEMES.light);
    currentMode = "Dark";
  } else {
    // Switch back to dark mode
    applyTheme(THEMES.dark);
    currentMode = "Light";
  }
});
