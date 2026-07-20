export interface Target {
  publicId: string
  displayName: string
  originalUrl: string
  normalisedUrl: string
  hostname: string
  environment: string
  owner: string | null
  authorisationConfirmed: boolean
  createdAt: string
  updatedAt: string
}

export interface CreateTargetInput {
  displayName: string
  url: string
  environment: string
  owner?: string
  authorisationConfirmed: boolean
}
