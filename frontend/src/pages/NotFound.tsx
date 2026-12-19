import { Link } from 'react-router-dom'
import { EmptyState } from '../components/ui'

export default function NotFound() {
  return <EmptyState title="Page not found" body="The page you asked for doesn't exist." action={<Link className="text-sm font-medium link" to="/">Go to the dashboard</Link>} />
}
