import type { Metadata } from 'next';
import { Geist, Geist_Mono } from 'next/font/google';
import './globals.css';
import { ProjectProvider } from '@/components/project-context';

const geistSans = Geist({
  variable: '--font-geist-sans',
  subsets: ['latin'],
});

const geistMono = Geist_Mono({
  variable: '--font-geist-mono',
  subsets: ['latin'],
});

export const metadata: Metadata = {
  title: 'Qrypta | Cryptographic Exposure',
  description: 'Enterprise cryptographic discovery, quantum-risk analysis, and PQC migration planning.',
};

const chunkRecoveryScript = `(()=>{const key='qrypta:module-recovery';const recover=(value)=>{const message=String(value&&value.message||value||'');if(!/Failed to fetch dynamically imported module|Importing a module script failed|Loading chunk/i.test(message))return;if(sessionStorage.getItem(key)===location.href)return;sessionStorage.setItem(key,location.href);location.reload()};addEventListener('unhandledrejection',event=>recover(event.reason));addEventListener('error',event=>recover(event.error||event.message));addEventListener('load',()=>setTimeout(()=>sessionStorage.removeItem(key),15000))})();`;

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <head><script dangerouslySetInnerHTML={{__html:chunkRecoveryScript}} /></head>
      <body
        className={`${geistSans.variable} ${geistMono.variable} antialiased`}
      >
        <ProjectProvider>{children}</ProjectProvider>
      </body>
    </html>
  );
}
