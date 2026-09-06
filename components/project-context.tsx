'use client';

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

import { api } from '@/lib/api';

export type Project = {id:string;name:string;description?:string};

type ProjectContextValue = {
  projects: Project[];
  selectedProject: Project | null;
  selectedProjectId: string | null;
  loadingProjects: boolean;
  selectProject: (projectId: string) => void;
  refreshProjects: (preferredProjectId?: string) => Promise<void>;
};

const ProjectContext = createContext<ProjectContextValue | null>(null);
const STORAGE_KEY = 'qrypta:selected-project';

export function ProjectProvider({children}:{children:React.ReactNode}) {
  const [projects,setProjects]=useState<Project[]>([]);
  const [selectedProjectId,setSelectedProjectId]=useState<string|null>(null);
  const [loadingProjects,setLoadingProjects]=useState(true);

  const refreshProjects = useCallback(async(preferredProjectId?:string)=>{
    setLoadingProjects(true);
    try {
      const rows=await api<Project[]>('/projects');
      setProjects(rows);
      setSelectedProjectId(current=>{
        const stored=typeof window==='undefined'?null:window.localStorage.getItem(STORAGE_KEY);
        const requested=preferredProjectId||current||stored;
        const next=rows.some(project=>project.id===requested)?requested:rows[0]?.id||null;
        if(typeof window!=='undefined'){
          if(next)window.localStorage.setItem(STORAGE_KEY,next);else window.localStorage.removeItem(STORAGE_KEY);
        }
        return next;
      });
    } catch {
      // Individual pages surface API errors; retain the last valid project context.
    } finally { setLoadingProjects(false); }
  },[]);

  useEffect(()=>{const timer=window.setTimeout(()=>void refreshProjects(),0);return()=>window.clearTimeout(timer)},[refreshProjects]);

  const selectProject=useCallback((projectId:string)=>{
    if(!projects.some(project=>project.id===projectId))return;
    setSelectedProjectId(projectId);
    window.localStorage.setItem(STORAGE_KEY,projectId);
  },[projects]);

  const selectedProject=useMemo(()=>projects.find(project=>project.id===selectedProjectId)||null,[projects,selectedProjectId]);
  return <ProjectContext.Provider value={{projects,selectedProject,selectedProjectId,loadingProjects,selectProject,refreshProjects}}>{children}</ProjectContext.Provider>;
}

export function useProject() {
  const context=useContext(ProjectContext);
  if(!context)throw new Error('useProject must be used inside ProjectProvider');
  return context;
}
