import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

export function middleware(request: NextRequest) {
  const token = request.cookies.get('aegis_token')?.value;
  const isLoginPage = request.nextUrl.pathname.startsWith('/login');
  
  // Public paths that don't require auth
  const publicPaths = ['/login', '/favicon.ico', '/_next'];
  
  if (!token && !publicPaths.some(p => request.nextUrl.pathname.startsWith(p)) && request.nextUrl.pathname !== '/') {
    // If no token and trying to access protected route (like /dashboard, /logs), redirect to /login
    return NextResponse.redirect(new URL('/login', request.url));
  }
  
  if (token && isLoginPage) {
    // If logged in and trying to access /login, redirect to /dashboard
    return NextResponse.redirect(new URL('/dashboard', request.url));
  }
  
  // Note: the root page '/' is kept public to show the marketing/info.
  // The 'Open Dashboard' button will trigger the redirect if not logged in.
  
  return NextResponse.next();
}

export const config = {
  matcher: ['/((?!api|_next/static|_next/image|favicon.ico).*)'],
};
