import type { Metadata } from 'next';
import './globals.css';
import AppLayout from '@/components/AppLayout';

export const metadata: Metadata = {
  title: 'Project Aegis - Portable Log Analysis',
  description: 'Air-Gapped Network Log Analysis & Threat Detection',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="bg-aegis-bg text-aegis-text min-h-screen">
        <AppLayout>{children}</AppLayout>
      </body>
    </html>
  );
}
