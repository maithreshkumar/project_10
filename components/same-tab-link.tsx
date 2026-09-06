'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import type { ComponentProps, MouseEvent } from 'react';

type SameTabLinkProps = Omit<ComponentProps<typeof Link>, 'target'>;

export function SameTabLink({ href, onClick, ...props }: SameTabLinkProps) {
  const router = useRouter();

  function navigate(event: MouseEvent<HTMLAnchorElement>) {
    onClick?.(event);
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }

    event.preventDefault();
    router.push(typeof href === 'string' ? href : href.pathname ?? '/');
  }

  return <Link {...props} href={href} target="_self" onClick={navigate} />;
}
