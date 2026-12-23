import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Maillet — ultra-lightweight self-hosted email API in Rust",
  description:
    "Send OTPs and notifications and receive mail on your own domains. One Linux binary, SQLite, about 11 MiB of memory at idle.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="font-sans antialiased">{children}</body>
    </html>
  );
}
