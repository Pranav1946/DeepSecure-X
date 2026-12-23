
import React, { useEffect } from "react";
import "./About.css";

function About() {
  useEffect(() => {
    const previousTitle = document.title;
    const aboutDescription =
      "Learn about DeepSecure-X, a multi-language static code security analysis platform created by Pranav Baalaaji R to identify potential vulnerabilities and explain security risks.";
    const aboutTitle =
      "About DeepSecure-X | AI-Powered Code Security Analysis";
    const metadata = [
      [
        document.querySelector('meta[name="description"]'),
        "content",
        aboutDescription,
      ],
      [
        document.querySelector('meta[property="og:title"]'),
        "content",
        aboutTitle,
      ],
      [
        document.querySelector('meta[property="og:description"]'),
        "content",
        aboutDescription,
      ],
      [
        document.querySelector('meta[property="og:url"]'),
        "content",
        "https://deep-secure-x.vercel.app/about",
      ],
      [
        document.querySelector('meta[name="twitter:title"]'),
        "content",
        aboutTitle,
      ],
      [
        document.querySelector('meta[name="twitter:description"]'),
        "content",
        aboutDescription,
      ],
      [
        document.querySelector('link[rel="canonical"]'),
        "href",
        "https://deep-secure-x.vercel.app/about",
      ],
    ];
    const previousMetadata = metadata.map(([element, attribute]) =>
      element?.getAttribute(attribute),
    );

    document.title = aboutTitle;
    metadata.forEach(([element, attribute, value]) => {
      element?.setAttribute(attribute, value);
    });

    return () => {
      document.title = previousTitle;
      metadata.forEach(([element, attribute], index) => {
        const previousValue = previousMetadata[index];
        if (element && previousValue !== null && previousValue !== undefined) {
          element.setAttribute(attribute, previousValue);
        }
      });
    };
  }, []);

  return (
    <main className="about-section" id="about">
      <div className="about-container">
        <h1>About <span>DeepSecure-X</span></h1>

        <p>
          DeepSecure-X is an AI-powered, multi-language static
          code security analysis platform designed to identify
          potential security vulnerabilities before code execution.
        </p>

        <p>
          It combines static code analysis with AI-driven security
          insights to help developers understand security risks,
          assess vulnerability severity, and improve code quality
          through actionable recommendations.
        </p>

        <div className="about-founder">
          <h2 id="founder">Founder &amp; Developer</h2>
          <p>DeepSecure-X was created by Pranav Baalaaji R.</p>
        </div>
      </div>
    </main>
  );
}

export default About;
