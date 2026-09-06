'use client';

import { useProject } from '@/components/project-context';

export function ProjectSwitcher({compact=false}:{compact?:boolean}) {
  const {projects,selectedProjectId,selectProject,loadingProjects}=useProject();
  const select=<select aria-label="Selected project" value={selectedProjectId||''} disabled={loadingProjects||!projects.length} onChange={event=>selectProject(event.target.value)}><option value="" disabled>{loadingProjects?'Loading projects…':'No projects'}</option>{projects.map(project=><option key={project.id} value={project.id}>{project.name}</option>)}</select>;
  if(compact)return <label className="upload-project-switcher">Selected project{select}</label>;
  return <div className="workspace-switcher"><span className="workspace-avatar">PR</span><span><strong>Selected project</strong>{select}</span></div>;
}
