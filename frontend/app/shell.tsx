"use client";
import NextLink from "next/link";
import { usePathname } from "next/navigation";
import { createContext, useContext, type ReactNode } from "react";
import { AppShell } from "@astryxdesign/core/AppShell";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { LinkProvider } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { Theme } from "@astryxdesign/core/theme";
import { TopNav, TopNavHeading, TopNavItem } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import { neutralTheme } from "@astryxdesign/theme-neutral/built";
import { api, useApi, type Me } from "@/lib/api";
import { Failure } from "./ui";

const MeContext = createContext<Me | null>(null);
export const useMe = () => useContext(MeContext)!;

const LINKS = [["/", "Overview"], ["/assets", "Assets"], ["/scans", "Scans"], ["/findings", "Findings"], ["/trust", "Trust check"]];

export function Shell({ children }: { children: ReactNode }) {
  const login = usePathname() === "/login";
  return (
    <Theme theme={neutralTheme}>
      <LinkProvider component={NextLink}>{login ? <main>{children}</main> : <Private>{children}</Private>}</LinkProvider>
    </Theme>
  );
}

function Private({ children }: { children: ReactNode }) {
  const path = usePathname();
  const { data: me, error } = useApi<Me>("/me");
  if (!me) return <main><VStack padding={6}>{error ? <Failure text={error} /> : <Text>Loading…</Text>}</VStack></main>;
  const links = me.role === "admin" ? [...LINKS, ["/admin", "Admin"]] : LINKS;
  return (
    <MeContext value={me}>
      <AppShell
        contentPadding={6}
        topNav={
          <TopNav
            label="Main"
            heading={<TopNavHeading heading="unisec" headingHref="/" />}
            startContent={links.map(([href, name]) => <TopNavItem key={href} href={href} label={name} isSelected={path === href} />)}
            endContent={
              <HStack gap={3} align="center">
                <Text type="supporting" color="secondary">{me.username} ({me.role})</Text>
                <Button label="Log out" size="sm" onClick={() => api("/logout", "POST").finally(() => location.assign("/login"))} />
              </HStack>
            }
          />
        }
      >
        <VStack gap={5} maxWidth={1200} style={{ marginInline: "auto" }}>{children}</VStack>
      </AppShell>
    </MeContext>
  );
}
