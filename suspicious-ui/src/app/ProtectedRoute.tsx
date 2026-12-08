import * as React from "react";
import { Navigate, useLocation } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { getMe } from "@/api/auth";
import { can, type Permission } from "@/api/permissions";
import PageLoader from "@/styles/components/PageLoader";

type Props = {
  children: React.ReactElement;

  /**
   * Optional gate. If provided, the user must hold this permission,
   * otherwise they are redirected to "/".
   * Example: <ProtectedRoute requirePerm="manage_settings">
   */
  requirePerm?: Permission;
};

export default function ProtectedRoute({ children, requirePerm }: Props) {
  const location = useLocation();

  const { data: me, isLoading, isError } = useQuery({
    queryKey: ["me"],
    queryFn: getMe,
    retry: false,
  });

  if (isLoading) {
    return <PageLoader />;
  }

  if (isError || !me) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }

  if (requirePerm && !can(me, requirePerm)) {
    return <Navigate to="/" replace />;
  }

  return children;
}